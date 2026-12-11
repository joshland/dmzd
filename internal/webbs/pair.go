// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Pair mode (Q-WEB-1, R-WEB-19 to R-WEB-24, docs/contracts/webbs-pairing.md). Two webbs on one link find each other over IPv6 link-local,
// prove to each other that the admin holds the peer's pairing code (a keyed hash bound to the peer's certificate, so a machine in the
// middle cannot answer for it), and then the first node's page drafts both gateway.yml files and hands the second its own.

const (
	// PairPort is the port of the pairing channel: UDP for the search, TCP (TLS) for the pairing itself. It is not the page's port.
	PairPort = 8445
	// PairTries are the wrong codes one remote address may send before it is locked for PairLockout.
	PairTries = 3
	// PairLockout is how long a locked remote address is refused.
	PairLockout = 5 * time.Minute
	// PairBudget is the wrong codes, from anywhere, after which pairing is switched off for the run (the page and the console go on).
	PairBudget = 12

	pairVersion  = 1
	pairProbe    = "dmzd-webbs-probe"
	pairNonceTTL = time.Minute
	// pairGroup is the link-local all-nodes group the search is sent to.
	pairGroup = "ff02::1"
)

// Peer is a webbs found on the link: what it announced, and the address to pair with.
type Peer struct {
	Name  string // the peer's host name
	Addr  string // host:port of its pairing channel (an IPv6 link-local address carries its zone)
	FP    string // SHA-256 of its certificate, as announced; the pairing proof is what binds it
	Iface string // the interface it was found on
}

// PeerInfo is what a paired node tells the other about itself: its name and the NICs the form offers for it.
type PeerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	NICs    []wireNIC
}

type wireNIC struct {
	Name    string `json:"name"`
	MAC     string `json:"mac"`
	Carrier bool   `json:"carrier"`
}

func toWire(n []NIC) []wireNIC {
	out := make([]wireNIC, 0, len(n))
	for _, x := range n {
		out = append(out, wireNIC{x.Name, x.MAC, x.Carrier})
	}
	return out
}

// Pairing is the pairing channel of one server run: the code, the listener, the lockout, and the link to the peer once paired.
type Pairing struct {
	srv    *Server
	name   string
	ifaces []string // interfaces to search and listen on (R-WEB-14: the one the admin chose)
	listen string   // an explicit listen address instead of the link-local ones (tests)

	mu           sync.Mutex
	code         string
	wrong        int
	off          bool
	tries        map[string]int
	locked       map[string]time.Time
	nonces       map[string]time.Time
	addrs        []string // where the channel listens
	fp           string
	link         *Link     // we paired with a peer and drive it
	paired       *PeerInfo // a peer paired with us and drives us
	tokens       map[string]bool
	found        []Peer   // the last search
	nodes        []Peer   // the peers named with --node (R-WEB-26)
	nodeProblems []string // --node entries that could not be used, and why
}

func newPairing(s *Server, name string, ifaces []string, listen, code string) (*Pairing, error) {
	if code == "" {
		var err error
		if code, err = NewCode(); err != nil {
			return nil, err
		}
	}
	return &Pairing{srv: s, name: name, ifaces: ifaces, listen: listen, code: normCode(code),
		tries: map[string]int{}, locked: map[string]time.Time{}, nonces: map[string]time.Time{}, tokens: map[string]bool{}}, nil
}

func normCode(c string) string { return strings.ToLower(strings.TrimSpace(c)) }

// Code is this node's pairing code: the other node's admin types it. It is not the login code.
func (p *Pairing) Code() string { p.mu.Lock(); defer p.mu.Unlock(); return p.code }

// NodeProblems is what is wrong with the `--node` entries (R-WEB-26), for the console and the page.
func (p *Pairing) NodeProblems() []string { return append([]string(nil), p.nodeProblems...) }

// Nodes is the peers named with `--node` that are in use.
func (p *Pairing) Nodes() []Peer { return append([]Peer(nil), p.nodes...) }

// Addrs are the addresses the pairing channel listens on.
func (p *Pairing) Addrs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.addrs...)
}

// Off reports that too many wrong codes switched pairing off for this run.
func (p *Pairing) Off() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.off }

// Link is the paired peer this node drives, or nil.
func (p *Pairing) Link() *Link { p.mu.Lock(); defer p.mu.Unlock(); return p.link }

// PairedBy is the peer that paired with this node and drives it, or nil.
func (p *Pairing) PairedBy() *PeerInfo { p.mu.Lock(); defer p.mu.Unlock(); return p.paired }

// ---- the proof

// Proof is the keyed hash both sides compute: the code is the key, and the message names who proves (role "c" or "s"), the certificate
// fingerprint the server presented, the client's identity and both nonces. A machine that relays the TLS session presents its own
// certificate, so the client hashes that fingerprint and the server, which hashes its own, disagrees: the proof fails.
func Proof(code, role, serverFP, clientFP, cn, sn string) string {
	m := hmac.New(sha256.New, []byte(normCode(code)))
	fmt.Fprintf(m, "dmzd-webbs-pair-v%d|%s|%s|%s|%s|%s", pairVersion, role, serverFP, clientFP, cn, sn)
	return hex.EncodeToString(m.Sum(nil))
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- the server side (the node that is being paired with)

func (p *Pairing) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pair/hello", p.hello)
	mux.HandleFunc("POST /pair/auth", p.auth)
	mux.HandleFunc("GET /pair/info", p.bearer(p.info))
	mux.HandleFunc("POST /pair/draft", p.bearer(p.draft))
	// R-WEB-45: the draft is a whole gateway.yml; every other call of the channel is small
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lim := int64(64 << 10)
		if r.URL.Path == "/pair/draft" {
			lim = peerBodyLimit
		}
		r.Body = http.MaxBytesReader(w, r.Body, lim)
		mux.ServeHTTP(w, r)
	})
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type helloReq struct {
	V  int    `json:"v"`
	CN string `json:"cn"`
}
type helloResp struct {
	V  int    `json:"v"`
	SN string `json:"sn"`
}

func (p *Pairing) hello(w http.ResponseWriter, r *http.Request) {
	var in helloReq
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.V != pairVersion || len(in.CN) < 16 || len(in.CN) > 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad hello"})
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.off {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pairing is switched off on this node"})
		return
	}
	if until, ok := p.locked[remoteHost(r)]; ok && time.Now().Before(until) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many wrong codes: locked for a while"})
		return
	}
	now := time.Now()
	for k, t := range p.nonces { // old nonces go
		if now.After(t) {
			delete(p.nonces, k)
		}
	}
	sn := randHex(16)
	p.nonces[remoteHost(r)+"|"+in.CN+"|"+sn] = now.Add(pairNonceTTL)
	writeJSON(w, http.StatusOK, helloResp{V: pairVersion, SN: sn})
}

type authReq struct {
	V       int    `json:"v"`
	CN      string `json:"cn"`
	SN      string `json:"sn"`
	Name    string `json:"name"` // the connecting node's host name
	ClientF string `json:"client_fp"`
	Proof   string `json:"proof"`
}

// authResp is the answer to an auth: the server's proof, the token and its info on success; the error and the tries left on a refusal.
type authResp struct {
	V     int      `json:"v"`
	Proof string   `json:"proof,omitempty"`
	Token string   `json:"token,omitempty"`
	Info  PeerInfo `json:"info"`
	Error string   `json:"error,omitempty"`
	Left  int      `json:"left"`
}

func (p *Pairing) auth(w http.ResponseWriter, r *http.Request) {
	var in authReq
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.V != pairVersion {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	host := remoteHost(r)
	p.mu.Lock()
	if p.off {
		p.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pairing is switched off on this node"})
		return
	}
	if until, ok := p.locked[host]; ok && time.Now().Before(until) {
		p.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many wrong codes: locked for a while"})
		return
	}
	key := host + "|" + in.CN + "|" + in.SN
	exp, seen := p.nonces[key]
	delete(p.nonces, key) // a nonce is used once, right or wrong
	code, fp := p.code, p.fp
	ok := code != "" && seen && time.Now().Before(exp) &&
		subtle.ConstantTimeCompare([]byte(Proof(code, "c", fp, in.ClientF, in.CN, in.SN)), []byte(in.Proof)) == 1
	if !ok {
		p.tries[host]++
		p.wrong++
		left := PairTries - p.tries[host]
		if p.tries[host] >= PairTries {
			p.locked[host] = time.Now().Add(PairLockout)
			p.tries[host] = 0
			left = 0
		}
		if p.wrong >= PairBudget {
			p.off = true
		}
		p.mu.Unlock()
		writeJSON(w, http.StatusForbidden, authResp{V: pairVersion, Error: "wrong code", Left: left})
		return
	}
	// the right code: it is used up, and the token is the peer's key to the rest of the channel
	token := randHex(32)
	p.tokens[token] = true
	p.tries[host] = 0
	p.code = ""
	p.paired = &PeerInfo{Name: cleanName(in.Name)}
	p.mu.Unlock()
	info := PeerInfo{Name: p.name, Version: pairVersionText(), NICs: toWire(p.srv.nicsNow())}
	writeJSON(w, http.StatusOK, authResp{V: pairVersion, Proof: Proof(code, "s", fp, in.ClientF, in.CN, in.SN), Token: token, Info: info})
}

// bearer lets a request through only with the token the pairing issued.
func (p *Pairing) bearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		p.mu.Lock()
		ok := tok != "" && p.tokens[tok]
		p.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not paired"})
			return
		}
		next(w, r)
	}
}

func (p *Pairing) info(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, PeerInfo{Name: p.name, Version: pairVersionText(), NICs: toWire(p.srv.nicsNow())})
}

type draftReq struct {
	YAML string `json:"yaml"`
}

// DraftResp is the peer's answer to a draft: where it saved the file, or why it did not.
type DraftResp struct {
	Path     string   `json:"path,omitempty"`
	Error    string   `json:"error,omitempty"`
	Messages []string `json:"messages,omitempty"`
}

// draft takes the other node's draft for this node: it validates it again (the sender's word is not enough) and writes it as the page
// does (R-WEB-7). Holding the pairing code is the consent (Q-WEB-1); this node's console reports the save.
func (p *Pairing) draft(w http.ResponseWriter, r *http.Request) {
	var in draftReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.YAML == "" {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			writeJSON(w, http.StatusRequestEntityTooLarge, DraftResp{Error: "the draft is larger than the " + humanBytes(mb.Limit) + " this node accepts; nothing was saved"})
			return
		}
		writeJSON(w, http.StatusBadRequest, DraftResp{Error: "the draft could not be read (empty or not JSON); nothing was saved"})
		return
	}
	if msgs := Validate([]byte(in.YAML)); len(msgs) > 0 {
		p.srv.opt.Activity.Event("peer-draft-received", "result", "failed", "error", "the draft does not validate on this node", "messages", strconv.Itoa(len(msgs)))
		writeJSON(w, http.StatusUnprocessableEntity, DraftResp{Error: "the draft does not validate on this node", Messages: msgs})
		return
	}
	by := ""
	if pb := p.PairedBy(); pb != nil {
		by = pb.Name
	}
	path, err := p.srv.writeDraftBy([]byte(in.YAML), by)
	if err != nil {
		p.srv.opt.Activity.Event("peer-draft-received", "peer", by, "result", "failed", "error", "could not save: "+err.Error())
		writeJSON(w, http.StatusInternalServerError, DraftResp{Error: "could not save: " + err.Error()})
		return
	}
	p.srv.opt.Activity.Event("peer-draft-received", "peer", by, "path", path, "result", "ok")
	writeJSON(w, http.StatusOK, DraftResp{Path: path})
}

func pairVersionText() string { return fmt.Sprintf("dmzd-webbs pair %d", pairVersion) }

// ---- start: the listeners

// Start opens the pairing channel: a TLS listener on each chosen interface's link-local address (or the explicit address), and the
// UDP responder that answers a search. It returns the addresses it listens on. A failure does not stop the server: pairing is simply
// not offered, and the page and the console say why.
func (p *Pairing) Start(ctx context.Context) ([]string, error) {
	cert, fp, err := p.srv.certAndFP()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.fp = fp
	p.mu.Unlock()
	var lns []net.Listener
	var errs []string
	var diags []*LinkDiag
	if p.listen != "" {
		ln, err := net.Listen("tcp", p.listen)
		if err != nil {
			return nil, err
		}
		lns = append(lns, ln)
	} else {
		for _, name := range p.ifaces {
			a, err := linkLocal(name)
			if err != nil {
				errs = append(errs, err.Error())
				var d *LinkDiag
				if errors.As(err, &d) {
					diags = append(diags, d)
				}
				continue
			}
			ln, err := net.Listen("tcp6", net.JoinHostPort(a+"%"+name, fmt.Sprint(PairPort)))
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			lns = append(lns, ln)
			go p.respond(ctx, name)
		}
	}
	if a := nodeListenAddr(p.srv.opt.Listen); len(p.nodes) > 0 && p.listen == "" && a != "" { // R-WEB-26: a named peer reaches this node on the page's address
		if ln, err := net.Listen("tcp", a); err != nil {
			errs = append(errs, err.Error())
		} else {
			lns = append(lns, ln)
		}
	}
	if len(lns) == 0 && len(p.nodes) == 0 { // with named peers this node can still pair OUT to them (R-WEB-26) without a listener of its own
		return nil, &PairNotOffered{Msgs: errs, Diags: diags}
	}
	srv := &http.Server{Handler: p.handler(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	var addrs []string
	for _, ln := range lns {
		addrs = append(addrs, ln.Addr().String())
		go func(ln net.Listener) { _ = srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }(ln)
	}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	p.mu.Lock()
	p.addrs = addrs
	p.mu.Unlock()
	return addrs, nil
}

// PairNotOffered is why the pairing channel could not start (R-WEB-25): the reasons, and the structured diagnoses among them, so that the console can offer
// the fix (R-WEB-28).
type PairNotOffered struct {
	Msgs  []string
	Diags []*LinkDiag
}

func (e *PairNotOffered) Error() string {
	return "pairing is not offered: " + strings.Join(e.Msgs, "; ")
}

// FixCommands is every fix command the diagnoses inside err offer, once each, in order (empty when err holds none).
func FixCommands(err error) []string {
	var np *PairNotOffered
	if !errors.As(err, &np) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range np.Diags {
		for _, c := range d.Fix {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// linkLocal is the IPv6 link-local address of an interface.
func linkLocal(name string) (string, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return "", diagnoseLink(sysNetDir, procIPv6Dir, name)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ap, ok := netip.AddrFromSlice(ipn.IP); ok && ap.Is6() && ap.IsLinkLocalUnicast() {
				return ap.String(), nil
			}
		}
	}
	return "", diagnoseLink(sysNetDir, procIPv6Dir, name) // R-WEB-25: the cause and the commands, not a guess
}

// ---- the search

type announce struct {
	V    int    `json:"v"`
	Name string `json:"name"`
	Port int    `json:"port"`
	FP   string `json:"fp"`
	LL   string `json:"ll,omitempty"` // the link-local address the pairing channel listens on (a NIC with a second address on the link may answer from another one)
}

// respond answers a search on one interface with this node's name, pairing port and certificate fingerprint: nothing secret.
func (p *Pairing) respond(ctx context.Context, name string) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return
	}
	conn, err := net.ListenMulticastUDP("udp6", ifi, &net.UDPAddr{IP: net.ParseIP(pairGroup), Port: PairPort})
	if err != nil {
		return
	}
	go func() { <-ctx.Done(); _ = conn.Close() }()
	buf := make([]byte, 512)
	var last time.Time
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// R-WEB-19: the chosen interface only. The socket is bound to the wildcard address and IPv6 delivers a group's frames to every socket
		// on the port, so a search on another interface reaches this one too; answering it would name this link's address on the other link.
		// The zone of a link-local source is the interface the frame came in on (no SO_BINDTODEVICE: webbs runs without root, R-WEB-25).
		if from.Zone != name {
			continue
		}
		var probe struct {
			V     int    `json:"v"`
			Probe string `json:"probe"`
		}
		if json.Unmarshal(buf[:n], &probe) != nil || probe.Probe != pairProbe || probe.V != pairVersion {
			continue
		}
		if time.Since(last) < 50*time.Millisecond { // a flood of probes gets no flood of answers
			continue
		}
		last = time.Now()
		p.mu.Lock()
		off, fp := p.off, p.fp
		p.mu.Unlock()
		if off {
			continue
		}
		ll, _ := linkLocal(name)
		b, _ := json.Marshal(announce{V: pairVersion, Name: p.name, Port: PairPort, FP: fp, LL: ll})
		_, _ = conn.WriteToUDP(b, from)
	}
}

// Discover searches the link for other webbs: it sends one probe on each chosen interface and collects the answers for the wait. It
// leaves out this node itself.
func (p *Pairing) Discover(ctx context.Context, wait time.Duration) ([]Peer, error) {
	found, err := p.discoverLink(ctx, wait)
	if len(p.nodes) == 0 { // R-WEB-26: the peers named with --node are in the result without a search (and a search that fails does not hide them)
		return found, err
	}
	seen := map[string]bool{}
	var out []Peer
	for _, pe := range append(append([]Peer(nil), found...), p.nodes...) {
		if !seen[pe.Addr] {
			seen[pe.Addr] = true
			out = append(out, pe)
		}
	}
	return out, nil
}

func (p *Pairing) discoverLink(ctx context.Context, wait time.Duration) ([]Peer, error) {
	if len(p.ifaces) == 0 {
		return nil, errors.New("no interface to search on")
	}
	conn, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	probe, _ := json.Marshal(map[string]any{"v": pairVersion, "probe": pairProbe})
	send := func() int {
		sent := 0
		for _, name := range p.ifaces {
			if _, err := conn.WriteTo(probe, &net.UDPAddr{IP: net.ParseIP(pairGroup), Port: PairPort, Zone: name}); err == nil {
				sent++
			}
		}
		return sent
	}
	if send() == 0 {
		return nil, errors.New("no interface to search on")
	}
	// multicast is lossy on some links (Wi-Fi power save above all): the probe is sent again a few times within the wait
	deadline := time.Now().Add(wait)
	next := time.Now().Add(wait / 4)
	p.mu.Lock()
	own := p.fp
	p.mu.Unlock()
	seen := map[string]bool{}
	var out []Peer
	buf := make([]byte, 1024)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(next)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				send()
				next = time.Now().Add(wait / 4)
				if next.After(deadline) {
					next = deadline
				}
				continue
			}
			break
		}
		var a announce
		ua, ok := from.(*net.UDPAddr)
		if json.Unmarshal(buf[:n], &a) != nil || !ok || seen[a.FP] {
			continue
		}
		pe, ok := peerFromAnswer(a, ua, own)
		if !ok {
			continue // only a link-local answer is a peer on this link
		}
		seen[a.FP] = true
		out = append(out, pe)
	}
	return out, nil
}

// peerFromAnswer turns an answer to a search into a peer, or says it is none: wrong version, no certificate, this node's own, a bad port, or a source that is
// not link-local. The peer is reached at the link-local address it names for its pairing channel (a node with several NICs on one link may answer from an
// address the channel does not listen on); that name is followed only when it is a link-local unicast address, and on the zone the answer came in on.
func peerFromAnswer(a announce, from *net.UDPAddr, ownFP string) (Peer, bool) {
	if a.V != pairVersion || a.FP == "" || a.FP == ownFP || a.Port < 1 || a.Port > 65535 || from == nil || !from.IP.IsLinkLocalUnicast() {
		return Peer{}, false
	}
	ip := from.IP.String()
	if ap, err := netip.ParseAddr(a.LL); err == nil && ap.Is6() && ap.IsLinkLocalUnicast() {
		ip = ap.WithZone("").String()
	}
	return Peer{Name: cleanName(a.Name), FP: a.FP, Iface: from.Zone, Addr: net.JoinHostPort(ip+"%"+from.Zone, fmt.Sprint(a.Port))}, true
}

// cleanName keeps an announced host name to what a host name may hold, so the page and the console show nothing else.
func cleanName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
		if b.Len() >= 63 {
			break
		}
	}
	return b.String()
}

// ---- the client side (the node that drives the pairing)

// Link is a paired peer this node drives: its address, the certificate it is pinned to, and the token the pairing gave.
type Link struct {
	Addr  string
	PinFP string
	Info  PeerInfo // what the peer said about itself at pairing
	token string
}

// ErrNotThePeersCode is a code that is obviously not the peer's: this node's own pairing code, this node's login code, or something that is not shaped like a
// code (R-WEB-29). It is a misunderstanding, not a failed attempt: it is refused on this node, nothing is sent to the peer and no try is used.
type ErrNotThePeersCode struct {
	Why string
	Own bool // this node's own pairing code (R-WEB-40: said again when it is typed twice)
}

func (e *ErrNotThePeersCode) Error() string { return e.Why }

// checkTypedCode refuses, before anything is sent, the codes that cannot be the peer's.
func (p *Pairing) checkTypedCode(typed string) error {
	c := strings.NewReplacer(" ", "", "-", "").Replace(normCode(typed))
	p.mu.Lock()
	own := p.code
	p.mu.Unlock()
	switch {
	case c != "" && c == own:
		return &ErrNotThePeersCode{Why: "That is this node's own pairing code. Type the pairing code shown on the other node, the one you are pairing with. Nothing was sent and no attempt was used.", Own: true}
	case c != "" && c == normCode(p.srv.code):
		return &ErrNotThePeersCode{Why: "That is this node's login code, which is for the browser. Type the pairing code shown on the other node's console. Nothing was sent and no attempt was used."}
	case len(c) != 8 || strings.Trim(c, codeAlphabet) != "":
		return &ErrNotThePeersCode{Why: "A pairing code is 8 letters and digits, like " + exampleCode + ". Check what the other node's console shows (it never has the characters 0, 1, l or o). Nothing was sent and no attempt was used."}
	}
	return nil
}

const exampleCode = "k7m2x9qa"

// ErrWrongCode is a code the peer refused; Left is how many tries the peer still allows from this address (0: locked).
type ErrWrongCode struct{ Left int }

func (e *ErrWrongCode) Error() string {
	if e.Left <= 0 {
		return "the code is wrong, and the peer now refuses this node for a while"
	}
	return fmt.Sprintf("the code is wrong: %d attempt(s) left", e.Left)
}

// baseURL is the https URL of a pairing address: the zone of an IPv6 link-local address ("%eth0") is escaped as a URL needs.
func baseURL(addr string) string { return "https://" + strings.Replace(addr, "%", "%25", 1) }

// pinnedClient talks TLS to a self-signed peer: the chain is not checked, the SHA-256 of the leaf is. With no pin it only records the
// fingerprint it saw (the first call of a pairing); with a pin it refuses any other certificate.
func pinnedClient(pin string, seen *string) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, //nolint:gosec // VerifyPeerCertificate below is the check
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				sum := sha256.Sum256(raw[0])
				got := hex.EncodeToString(sum[:])
				if seen != nil {
					*seen = got
				}
				if pin != "" && got != pin {
					return errors.New("the peer's certificate is not the one that was paired with")
				}
				return nil
			}},
	}}
}

// call does one JSON request and returns the status; the body is decoded into out when it is not nil.
func call(c *http.Client, method, url, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(out)
	}
	return resp.StatusCode, nil
}

// Connect pairs with the peer at addr using the peer's pairing code. On success this node holds the link. A wrong code is an
// *ErrWrongCode and changes nothing here; the peer counts it and locks this node out after PairTries. The fingerprint the proof is
// bound to is the one this very connection presented, and the peer's own proof is checked before anything is trusted.
func (p *Pairing) Connect(ctx context.Context, addr, code string) (*Link, error) {
	if err := p.checkTypedCode(code); err != nil { // R-WEB-29: a misunderstanding is not an attempt
		return nil, err
	}
	p.mu.Lock()
	clientFP := p.fp
	p.mu.Unlock()
	var serverFP string
	c := pinnedClient("", &serverFP)
	base := baseURL(addr)
	cn := randHex(16)
	var h helloResp
	st, err := call(c, http.MethodPost, base+"/pair/hello", "", helloReq{V: pairVersion, CN: cn}, &h)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the peer: %w", err)
	}
	switch st {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, errors.New("the peer refuses this node for a while after wrong codes")
	case http.StatusServiceUnavailable:
		return nil, errors.New("pairing is switched off on the peer")
	default:
		return nil, fmt.Errorf("the peer answered %d to the hello", st)
	}
	pin := serverFP // the certificate of the connection the proof is made on; every later call is pinned to it
	c = pinnedClient(pin, nil)
	var a authResp
	st, err = call(c, http.MethodPost, base+"/pair/auth", "", authReq{V: pairVersion, CN: cn, SN: h.SN, Name: p.name, ClientF: clientFP,
		Proof: Proof(code, "c", pin, clientFP, cn, h.SN)}, &a)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the peer: %w", err)
	}
	switch {
	case st == http.StatusForbidden:
		return nil, &ErrWrongCode{Left: a.Left}
	case st == http.StatusTooManyRequests:
		return nil, errors.New("the peer refuses this node for a while after wrong codes")
	case st != http.StatusOK:
		return nil, fmt.Errorf("the peer answered %d to the proof", st)
	}
	if subtle.ConstantTimeCompare([]byte(Proof(code, "s", pin, clientFP, cn, h.SN)), []byte(a.Proof)) != 1 || a.Token == "" {
		return nil, errors.New("the peer did not prove it holds the code: not paired")
	}
	l := &Link{Addr: addr, PinFP: pin, Info: a.Info, token: a.Token}
	p.mu.Lock()
	p.link = l
	p.mu.Unlock()
	return l, nil
}

// Refresh asks the paired peer for its name and NICs again (a cable may have been plugged in since).
func (l *Link) Refresh() (PeerInfo, error) {
	var in PeerInfo
	st, err := call(pinnedClient(l.PinFP, nil), http.MethodGet, baseURL(l.Addr)+"/pair/info", l.token, nil, &in)
	if err != nil {
		return PeerInfo{}, fmt.Errorf("cannot reach the peer: %w", err)
	}
	if st != http.StatusOK {
		return PeerInfo{}, fmt.Errorf("the peer answered %d", st)
	}
	l.Info = in
	return in, nil
}

// Send hands the peer its draft. The peer validates it again and saves it; the answer says where, or why not.
func (l *Link) Send(yaml []byte) (DraftResp, error) {
	var out DraftResp
	st, err := call(pinnedClient(l.PinFP, nil), http.MethodPost, baseURL(l.Addr)+"/pair/draft", l.token, draftReq{YAML: string(yaml)}, &out)
	if err != nil {
		return DraftResp{}, fmt.Errorf("cannot reach the peer: %w", err)
	}
	if st != http.StatusOK {
		if out.Error == "" {
			out.Error = fmt.Sprintf("the peer answered %d", st)
		}
		return out, errors.New(out.Error)
	}
	return out, nil
}
