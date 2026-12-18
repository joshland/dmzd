// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

// Options of the server.
type Options struct {
	Listen   string                   // host:port: loopback by default (Q-API-2: 127.0.0.1:8444); another address only with Network
	Network  bool                     // the admin chose a network address (an interface, or all of them): R-WEB-14
	SysRoot  string                   // where the interfaces are listed (default /sys/class/net)
	OutDir   string                   // the local folder the draft is written to
	StateDir string                   // the certificate and key (mode 0600 for the key), created 0700
	Idle     time.Duration            // the server stops after this long without a request (default 30 minutes)
	Attempts int                      // wrong codes before the server stops (default 5)
	Code     string                   // the one-time code; empty means a new random one
	Ready    func(fingerprint string) // called once the listener is open, with the certificate's SHA-256
	// Pair mode (Q-WEB-1): the interfaces to search and pair on (the one the admin chose to listen on); none, no pairing. PairListen is an
	// explicit address for the pairing channel instead of the link-local ones (tests), PairCode a fixed pairing code, PairName the host name
	// announced (default: the machine's).
	PairIfaces []string
	PairListen string
	PairCode   string
	PairName   string
	PairNodes  []string          // the peers named with --node (R-WEB-26): addresses or host names, this machine's own ones are ignored
	Activity   *Activity         // the operator's log and step state (R-WEB-41); nil logs nothing
	Pinger     Pinger            // pings a planned address from the device itself (R-WEB-51); nil means the check is a warning
	TFDir      string            // the Terraform plan folder (R-WEB-62); empty: ~/.dmzd/terraform of the operating user
	PairUp     func(code string) // called once when a pairing channel that could not start has started (R-WEB-25), with the pairing code
	// Workstation mode (R-WEB-56, R-WEB-57, R-WEB-58): no node is held; Socket is the unix socket served beside the loopback address.
	Workstation bool
	Socket      string
	Targets     []FlowTarget // what the session can end on; default NodeTarget, or the device and Terraform targets in workstation mode
	Runner      Runner       // runs ssh and ssh-keyscan (default the real ones)
	KnownHosts  string       // the webbs-private known_hosts (default ~/.dmzd/known_hosts)
	// R-WEB-73 (Q-WEB-11): the daemon's provisioning listener and the unit's apply token; both empty outside provisioning. APICert is the certificate
	// the listener is pinned to (default /etc/dmz/api.crt).
	ApplyAPI, ApplyToken, APICert string
}

// Saved is what the server reports when the admin saves a valid draft.
type Saved struct {
	Path        string
	Fingerprint string // SHA-256 of the certificate, for the admin to compare with the browser's warning
	By          string // the paired node that sent this draft, when it was not saved from this node's own page
}

// Server is one web bootstrap run: one code, one session, one saved draft.
type Server struct {
	opt     Options
	code    string
	mu      sync.Mutex
	failed  int
	session string
	saved   chan Saved
	stop    chan error
	last    time.Time
	fp      string
	savedOK bool   // a draft was written (R-WEB-40)
	savedBy string // the peer that sent it, if any
	pair    *Pairing
	pairErr error
	peerUID func(peer, local netip.AddrPort) (int, bool) // R-WEB-74: the owner of a loopback peer's socket; nil reads /proc
	edit    editState                                    // the whole-file editor's document (R-WEB-32)
	recheck chan struct{}                                // Check again (R-WEB-25): an immediate new try of the pairing channel
	// the enforced flow (R-WEB-46)
	flow          *Flow
	flowFree      bool   // the gate is open: tests of single routes only (flowFreeDefault)
	device        string // the validated drafts of step 1 (this node's, the peer's)
	deviceB       string
	importRaw     string // the converted files as the import handed them over, before they were mapped onto the device
	importRawPeer string
	ws            wsState // the node read through the probe login (R-WEB-58)
	drv           Driver  // R-WEB-52
	drvOnce       sync.Once
	pending       *applyPending // R-WEB-73: the apply that waits for its confirm
}

const codeAlphabet = "abcdefghijkmnpqrstuvwxyz23456789" // no 0, 1, l, o: a code typed by hand

// NewCode is a one-time code of eight characters.
func NewCode() (string, error) {
	out := make([]byte, 8)
	max := big.NewInt(int64(len(codeAlphabet)))
	for i := range out {
		k, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = codeAlphabet[k.Int64()]
	}
	return string(out), nil
}

// New checks the options and makes the server. The listener is not started until Run.
func New(opt Options) (*Server, error) {
	host, _, err := net.SplitHostPort(opt.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen address %q: %w", opt.Listen, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, fmt.Errorf("listen address %q: a host name is refused; give an IP address", opt.Listen)
	}
	if !ip.IsLoopback() && !opt.Network {
		return nil, fmt.Errorf("listen address %q: only loopback (127.0.0.1 or ::1) unless the admin chose a network address (--network, or the console choice); the default reaches the server with an SSH port forward", opt.Listen)
	}
	if opt.SysRoot == "" {
		opt.SysRoot = "/sys/class/net"
	}
	if opt.Idle == 0 {
		opt.Idle = 30 * time.Minute
	}
	if opt.Attempts == 0 {
		opt.Attempts = 5
	}
	s := &Server{opt: opt, code: opt.Code, saved: make(chan Saved, 1), recheck: make(chan struct{}, 1), stop: make(chan error, 1), last: time.Now()}
	s.flow, s.flowFree = NewFlow(), flowFreeDefault
	s.flow.OnStep = func(st Step) { s.opt.Activity.FlowStep(st, s.flow.Answers()) } // R-WEB-55
	if opt.Activity != nil && opt.Activity.Prev != nil {
		s.flow.Previous(opt.Activity.Prev.Walk)
	}
	if s.code == "" {
		if s.code, err = NewCode(); err != nil {
			return nil, err
		}
	}
	if len(opt.PairIfaces) > 0 || opt.PairListen != "" || len(opt.PairNodes) > 0 {
		name := opt.PairName
		if name == "" {
			name, _ = os.Hostname()
		}
		if s.pair, err = newPairing(s, cleanName(name), opt.PairIfaces, opt.PairListen, opt.PairCode); err != nil {
			return nil, err
		}
		s.pair.nodes, s.pair.nodeProblems = explicitPeers(opt.PairNodes, ownAddrs(opt.Listen), lookupAddrs)
		if len(opt.PairNodes) > 0 && opt.PairListen == "" && nodeListenAddr(opt.Listen) == "" {
			s.pair.nodeProblems = append(s.pair.nodeProblems, "this node listens on loopback, so a named peer cannot reach it: this node can pair out to them, not be paired with from them (listen on a network address for that)")
		}
	}
	return s, nil
}

// PairError is why pairing is not offered, when pair mode was asked for and could not start (known once Run has started).
func (s *Server) PairError() error { s.mu.Lock(); defer s.mu.Unlock(); return s.pairErr }

// Recheck asks for an immediate new try of the pairing channel (R-WEB-25), for the console after a fix has been run.
func (s *Server) Recheck() {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
}

// pairRetryEvery is how often a pairing channel that could not start is tried again (R-WEB-25).
const pairRetryEvery = 3 * time.Second

// retryPairing calls start every `every` and whenever `recheck` is signalled, until it succeeds (then onUp is called once) or ctx ends.
func retryPairing(ctx context.Context, start func() error, every time.Duration, recheck <-chan struct{}, onUp func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-recheck:
		}
		if ctx.Err() == nil && start() == nil {
			onUp()
			return
		}
	}
}

// Pairing is the pairing channel of this run, or nil when pair mode is off.
func (s *Server) Pairing() *Pairing { return s.pair }

// certAndFP loads or makes the certificate of the state folder and returns it with its SHA-256.
func (s *Server) certAndFP() (tls.Certificate, string, error) {
	if err := os.MkdirAll(s.opt.StateDir, 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := api.EnsureCert(filepath.Join(s.opt.StateDir, "cert.pem"), filepath.Join(s.opt.StateDir, "key.pem"), net.ParseIP("127.0.0.1"))
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("certificate: %w", err)
	}
	fp := ""
	if len(cert.Certificate) > 0 {
		sum := sha256.Sum256(cert.Certificate[0])
		fp = hex.EncodeToString(sum[:])
	}
	return cert, fp, nil
}

// Code is the one-time code the admin types in the browser. The CLI prints it once.
func (s *Server) Code() string { return s.code }

// CodeFree says whether the admin's own account reaches this server without the code (R-WEB-74): workstation mode on a loopback listener.
func (s *Server) CodeFree() bool { return s.opt.Workstation && s.loopbackListen() }

// Fingerprint is the SHA-256 of the server's certificate, known after Run has started the listener.
func (s *Server) Fingerprint() string { s.mu.Lock(); defer s.mu.Unlock(); return s.fp }

// Run serves until the admin saves a valid draft (it returns Saved), the context ends, the idle time runs out, or too many codes
// are wrong (an error).
func (s *Server) Run(ctx context.Context) (Saved, error) {
	cert, fp, err := s.certAndFP()
	if err != nil {
		return Saved{}, err
	}
	s.mu.Lock()
	s.fp = fp
	s.mu.Unlock()
	ln, err := net.Listen("tcp", s.opt.Listen)
	if err != nil {
		return Saved{}, err
	}
	if s.pair != nil {
		// pairing is an extra: a failure to open it leaves the page as it was, and the console says so through PairError
		start := func() error {
			_, err := s.pair.Start(ctx)
			s.mu.Lock()
			s.pairErr = err
			s.mu.Unlock()
			return err
		}
		if start() != nil {
			// R-WEB-25: no restart needed once the admin has fixed the interface: try again every few seconds and on Check again
			go retryPairing(ctx, start, pairRetryEvery, s.recheck, func() {
				if s.opt.PairUp != nil {
					s.opt.PairUp(s.pair.Code())
				}
			})
		}
	}
	if s.opt.Socket != "" { // R-WEB-56
		closeSock, err := s.serveSocket()
		if err != nil {
			return Saved{}, err
		}
		defer closeSock()
	}
	if s.opt.Ready != nil {
		s.opt.Ready(s.Fingerprint())
	}
	srv := &http.Server{
		Handler:           s.routes(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				s.halt(ctx.Err())
				return
			case <-t.C:
				s.mu.Lock()
				idle := time.Since(s.last) > s.opt.Idle
				s.mu.Unlock()
				if idle {
					s.halt(errors.New("no request for " + s.opt.Idle.String() + ": stopped"))
					return
				}
			}
		}
	}()
	go func() { _ = srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	select {
	case sv := <-s.saved:
		return sv, nil
	case err := <-s.stop:
		return Saved{}, err
	}
}

// halt ends Run with an error; a second call is a no-op.
func (s *Server) halt(err error) {
	select {
	case s.stop <- err:
	default:
	}
}

func (s *Server) touch() { s.mu.Lock(); s.last = time.Now(); s.mu.Unlock() }

// authed reports whether the request carries the session cookie of a correct code, or comes from the admin's own account on a workstation
// (R-WEB-74).
func (s *Server) authed(r *http.Request) bool {
	if s.ownAccount(r) {
		return true
	}
	c, err := r.Cookie("webbs")
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.session != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.session)) == 1
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("GET /style.css", s.style)
	mux.HandleFunc("GET /fonts/{name}", s.font) // R-WEB-17: the design's bundled fonts, the same files as the API's page (R-API-35)
	mux.HandleFunc("GET /{$}", s.guard(s.getForm))
	mux.HandleFunc("GET /feature/{id}", s.guard(s.getFeature))                // R-WEB-67: any feature, at any time
	mux.HandleFunc("POST /feature/{id}", s.guard(s.postFeature))              // the draft only, never a file
	mux.HandleFunc("POST /feature/{id}/on", s.guard(s.postFeatureOn))         // R-WEB-72: a starting section
	mux.HandleFunc("POST /feature/zones/nics", s.guard(s.postZoneNICs))       // R-WEB-70: zones to NICs, the device only
	mux.HandleFunc("POST /feature/zones/devices", s.guard(s.postZoneDevices)) // R-WEB-70, Q-WEB-13: device names, the workstation only
	mux.HandleFunc("POST /draft", s.guard(s.postDraft))
	mux.HandleFunc("POST /save", s.guard(s.postSave))
	// R-WEB-46: the editor needs the import (step 2), saving from it the review (step 4)
	mux.HandleFunc("GET /edit", s.guard(s.getEdit))
	mux.HandleFunc("POST /edit/load", s.guard(s.postEditLoad))
	mux.HandleFunc("POST /edit/check", s.guard(s.postEditCheck))
	mux.HandleFunc("POST /edit/save", s.guard(s.postEditSave))
	s.flowRoutes(mux)
	mux.HandleFunc("GET /driver", s.guard(s.getDriver))
	mux.HandleFunc("POST /release", s.guard(s.postRelease))
	mux.HandleFunc("GET /pair", s.guard(s.getPair))
	mux.HandleFunc("POST /pair/recheck", s.guard(s.postPairRecheck))
	mux.HandleFunc("POST /pair/search", s.guard(s.postPairSearch))
	mux.HandleFunc("POST /pair/connect", s.guard(s.postPairConnect))
	s.importRoutes(mux)      // R-WEB-16
	s.workstationRoutes(mux) // R-WEB-58
	return s.headers(mux)
}

// headers: no framing, scripts and the module only from this origin (R-WEB-16), no outside form targets; a page is never cached.
func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin") // no-referrer makes a browser send Origin: null on a form post
		h.Set("Cache-Control", "no-store")
		s.touch()
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(r.URL.Path)) // R-WEB-45: per route
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		s.logStatus(r, sw)
	})
}

func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authed(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			// a page from another site cannot post here: the cookie is SameSite=Strict, and a stated origin must be the host this request
			// was sent to (whatever address the admin reached the server at: loopback, the forwarded name or a network address, R-WEB-3)
			o := r.Header.Get("Origin")
			nullOK := o == "null" && r.Header.Get("Sec-Fetch-Site") == "same-origin"
			if o != "" && o != "null" && !sameOrigin(o, r.Host) || o == "null" && !nullOK {
				// the console says what the browser sent, so a refusal can be read without the browser's developer tools (no secret is logged)
				fmt.Fprintf(os.Stderr, "dmzd-webbs: refused %s %s: origin=%q host=%q sec-fetch-site=%q\n", r.Method, r.URL.Path, o, r.Host, r.Header.Get("Sec-Fetch-Site"))
				s.refuse(w, http.StatusForbidden, "This page was not sent from the address the server was reached at.",
					"Open the address printed on the console in the browser, and send the page from there.", "/", "Back to the start")
				return
			}
		}
		if !s.guardCheck(w, r) { // R-WEB-52, R-WEB-53
			return
		}
		next(w, r)
	}
}

// nicArgs is the argument of the NIC option list: the interfaces and the MAC the form has now.
type nicArgs0 struct {
	NICs []NIC
	Cur  string
}

// sameOrigin: the origin's scheme is https and its host:port is the host the request was sent to.
func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || host == "" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

// execPage runs one page of a clone of pages with boxes bound (R-WEB-67). Every page goes through it: html/template refuses to clone a template that has run.
func execPage(w io.Writer, name string, data any, boxes func() []Box) error {
	t, err := pages.Clone()
	if err != nil {
		return err
	}
	if boxes != nil {
		t = t.Funcs(template.FuncMap{"boxes": boxes})
	}
	return t.ExecuteTemplate(w, name, data)
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"nicArgs": func(n []NIC, cur string) nicArgs0 { return nicArgs0{NICs: n, Cur: strings.ToLower(cur)} },
	"hf":      hostField,
	"hfn":     hostFieldNode,
	"boxes":   func() []Box { return nil }, // bound to the session per request in render (R-WEB-67)
}).Parse(pageHTML + editTmpl + refusedTmpl + flowTmpl + checksTmpl + tfuiTmpl + featureTmpl))

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b bytes.Buffer
	if err := execPage(&b, name, data, s.boxes); err != nil {
		s.refuse(w, http.StatusInternalServerError, "The page could not be drawn ("+err.Error()+").", "Nothing was changed. Reload the page; if it persists, read the log with dmzd-webbs log.", "/", "Back to the start")
		return
	}
	_, _ = w.Write(b.Bytes())
}

func (s *Server) style(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = io.WriteString(w, styleSheet)
}

// font serves one of the design's bundled fonts (R-WEB-17), read from the API page's files so both pages carry the same ones; only a .woff2 by its
// plain name, nothing else in that folder.
func (s *Server) font(w http.ResponseWriter, r *http.Request) {
	n := r.PathValue("name")
	if !fontName.MatchString(n) {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(api.UI(), "fonts/"+n)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	_, _ = w.Write(b)
}

var fontName = regexp.MustCompile(`\A[a-z0-9-]+\.woff2\z`)

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	if s.ownAccount(r) { // R-WEB-74: nothing to type
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "login", map[string]any{"Failed": false})
}

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/login", "Back to the code") {
		return
	}
	got := strings.ToLower(strings.TrimSpace(r.PostForm.Get("code")))
	s.mu.Lock()
	if s.session != "" {
		// the code works once: a second login is refused until the server stops
		s.mu.Unlock()
		s.refuse(w, http.StatusForbidden, "The code was already used.", "Restart dmzd-webbs on the console for a new code.", "/login", "Back to the code")
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.code)) != 1 {
		s.failed++
		left := s.opt.Attempts - s.failed
		if left <= 0 {
			s.mu.Unlock()
			s.halt(errors.New("too many wrong codes: stopped"))
			s.refuse(w, http.StatusForbidden, "Too many wrong codes: dmzd-webbs has stopped.", "Start dmzd-webbs again on the console for a new code.", "", "")
			return
		}
		s.mu.Unlock()
		s.render(w, "login", map[string]any{"Failed": true, "Left": left})
		return
	}
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	s.session = hex.EncodeToString(tok)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "webbs", Value: s.session, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// fieldNames are the form's inputs, in the order the page shows them. The save step reposts every one of them.
var fieldNames = []string{"topology", "hostname", "wan_name", "wan_mac", "wan_address", "wan_gateway", "wan_dns",
	"lan_name", "lan_mac", "lan_address", "dhcp", "dhcp_from", "dhcp_to", "lan_dns",
	"role", "ha_mac", "ha_name", "ha_address", "ha_peer", "vip_wan", "vip_lan", "vrid", "peer_lan", "witness",
	"wan_mac2", "lan_mac2", "lan_vlan", "ha_kind", "ha_vlan"}

func init() {
	for _, f := range planFields {
		fieldNames = append(fieldNames, f.Field+"_host")
		if f.V6 {
			fieldNames = append(fieldNames, f.Field) // a post with the full IPv6 field and no host part survives the save step
		}
	}
	fieldNames = append(fieldNames, planExtra...)
}

// zoneRows is how many extra LAN zones the form offers.
const zoneRows = 2

func init() {
	for i := 0; i < zoneRows; i++ {
		for _, f := range []string{"name", "nic", "vlan", "address", "dhcp", "dhcp_from", "dhcp_to", "dns", "towan"} {
			fieldNames = append(fieldNames, fmt.Sprintf("zone%d_%s", i+1, f))
		}
	}
}

// zonesFrom reads the extra zone rows; an empty row (no name, no NIC) is left out.
func zonesFrom(get func(string) string, on func(string) bool, v6 func(int) bool) []Zone {
	var out []Zone
	for i := 1; i <= zoneRows; i++ {
		k := func(f string) string { return fmt.Sprintf("zone%d_%s", i, f) }
		if get(k("name")) == "" && get(k("nic")) == "" && get(k("vlan")) == "" {
			continue
		}
		vlan, _ := strconv.Atoi(get(k("vlan")))
		out = append(out, Zone{
			Name: get(k("name")), MAC: strings.ToLower(get(k("nic"))), VLAN: vlan, Address: get(k("address")),
			DHCP: on(k("dhcp")), DHCPFrom: get(k("dhcp_from")), DHCPTo: get(k("dhcp_to")),
			DNS: on(k("dns")), ToWAN: on(k("towan")),
			V6: v6(i), V6Prefix: get(k("v6_prefix")), V6Addr: get(k("v6_address")),
		})
	}
	return out
}

// formFromValues reads the admin's fields. Missing fields are empty strings: the form checks decide.
func formFromValues(posted url.Values) Form {
	p := expandPlan(posted)
	get := func(k string) string { return strings.TrimSpace(p.Get(k)) }
	mac := func(k string) string { return strings.ToLower(get(k)) }
	vrid, _ := strconv.Atoi(get("vrid"))
	lanVLAN, _ := strconv.Atoi(get("lan_vlan"))
	f := Form{
		Topology: get("topology"), Hostname: get("hostname"),
		WANName: get("wan_name"), WANMAC: mac("wan_mac"), WANAddress: get("wan_address"), WANGateway: get("wan_gateway"),
		LANName: get("lan_name"), LANMAC: mac("lan_mac"), LANAddress: get("lan_address"),
		DHCP: p.Get("dhcp") == "on", DHCPFrom: get("dhcp_from"), DHCPTo: get("dhcp_to"), LANDNS: p.Get("lan_dns") == "on",
		Role: get("role"), HAMAC: mac("ha_mac"), HAName: get("ha_name"), HAAddr: get("ha_address"), HAPeer: get("ha_peer"),
		VIPWAN: get("vip_wan"), VIPLAN: get("vip_lan"), VRID: vrid, PeerLAN: get("peer_lan"), Witness: get("witness"),
		WANMAC2: mac("wan_mac2"), LANMAC2: mac("lan_mac2"), LANVLAN: lanVLAN,
	}
	f.WANDNS = strings.FieldsFunc(p.Get("wan_dns"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' })
	v6on := func(row string) bool { return v6Enabled(p, row) }
	f.Zones = zonesFrom(get, func(k string) bool { return p.Get(k) == "on" }, func(i int) bool { return v6on(fmt.Sprintf("zone%d", i)) })
	if v6on("wan") {
		f.WANv6, f.WANv6Address, f.WANv6Gateway = get("wan_v6_mode"), get("wan_v6_address"), get("wan_v6_gateway")
		if f.WANv6 == "" {
			f.WANv6 = "slaac"
		}
	}
	if v6on("lan") {
		f.LANv6, f.LANv6Prefix, f.LANv6Address, f.VIPLAN6 = true, get("lan_v6_prefix"), get("lan_v6_address"), get("vip_lan6")
	}
	if get("ha_kind") == "vlan" { // R-WEB-47: the HA link as a VLAN on the LAN NIC
		f.HAVLAN, _ = strconv.Atoi(get("ha_vlan"))
		if f.HAVLAN == 0 {
			f.HAVLAN = -1 // asked for, not given: the draft check says the id is wrong, and the form does not fall back to a NIC
		}
		f.HAMAC = ""
	}
	if f.HAName == "" {
		f.HAName = "ha0"
	}
	return f
}

// kv is one hidden input of the save form.
type kv struct{ K, V string }

type view struct {
	F        Form
	YAML     string
	Messages []string
	Valid    bool
	Saved    string
	Hidden   []kv
	NICs     []NIC
	Zones    []zoneRow  // always zoneRows rows
	P        Plan       // the network plan as posted (R-WEB-17)
	Expect   expectView // what step 1 asks, changes and does next (R-WEB-54)
	Can      Caps       // what the session's targets can do (R-WEB-57)
	// pair mode (R-WEB-22)
	Paired    bool
	PairOn    bool // pairing is offered: the page links to the search
	PeerName  string
	PeerWhere string
	PairedBy  string // a peer that paired with this node and is setting it up
	PeerForm  Form
	PeerYAML  string
	PeerSaved string
	Node0     nodeView
	Node1     nodeView
}

// zoneRow is one extra zone row of the form: its number on the page and its values.
type zoneRow struct {
	N int
	Z Zone
}

// nicsNow reads the interfaces for the page; a failure leaves the list empty (the page then takes a typed MAC).
func (s *Server) nicsNow() []NIC {
	if n, ok := s.probedNICs(); ok { // R-WEB-12, R-WEB-58: a connected node is the listing source
		return n
	}
	n, _ := ListNICs(s.opt.SysRoot)
	return n
}

// zoneRowsOf pads the zones to the form's rows.
func zoneRowsOf(z []Zone) []zoneRow {
	out := make([]zoneRow, zoneRows)
	for i := range out {
		out[i].N = i + 1
		if i < len(z) {
			out[i].Z = z[i]
		}
	}
	return out
}

// hiddenFrom carries the admin's values into the save form.
func hiddenFrom(p url.Values) []kv {
	var out []kv
	for _, k := range fieldNames {
		if v := p[k]; len(v) > 0 {
			out = append(out, kv{k, strings.Join(v, ", ")})
		}
	}
	return out
}

func (s *Server) getForm(w http.ResponseWriter, r *http.Request) {
	v := s.formView(nil)
	switch t := r.URL.Query().Get("topology"); t { // R-WEB-69: the HA box's mode picker opens the device form on that style
	case Standalone, VIPHA, SharedHA:
		if s.pair == nil || s.pair.Link() == nil {
			v.F.Topology = t
		}
	}
	s.render(w, "form", v)
}

func defaultForm() Form {
	return Form{Topology: Standalone, WANName: "wan0", WANAddress: "dhcp", LANName: "lan0", LANAddress: "10.10.0.1/24",
		DHCPFrom: "10.10.0.100", DHCPTo: "10.10.0.253", LANDNS: true, DHCP: true, Role: "primary", HAName: "ha0", VRID: 10}
}

func (s *Server) postDraft(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/", "Back to the form") {
		return
	}
	v := s.formView(r.PostForm)
	b0, b1, err := s.check(&v)
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The draft could not be made ("+err.Error()+").", "Nothing was changed. Check the fields and send the page again.", "/", "Back to the form")
		return
	}
	if v.Valid {
		if why := s.deviceDone(b0, b1); why != "" { // step 1 is complete (R-WEB-46) unless a pair has no HA link (R-WEB-47)
			v.Valid = false
			v.Messages = append(v.Messages, why)
		}
	}
	s.render(w, "form", v)
}

func (s *Server) postSave(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/", "Back to the form") {
		return
	}
	v := s.formView(r.PostForm)
	b0, b1, err := s.check(&v)
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The draft could not be made ("+err.Error()+").", "Nothing was changed. Check the fields and send the page again.", "/", "Back to the form")
		return
	}
	if !v.Valid {
		v.Valid = false
		s.render(w, "form", v)
		return
	}
	if why := s.deviceDone(b0, b1); why != "" { // the draft is valid: step 1 is complete (R-WEB-46) unless a pair has no HA link (R-WEB-47)
		v.Valid = false
		v.Messages = append(v.Messages, why)
		s.render(w, "form", v)
		return
	}
	if v.Paired {
		// the peer first: its draft is validated again there, and a refusal leaves both nodes as they were
		resp, err := s.sendPeer(b1)
		if err != nil {
			v.Valid = false
			v.Messages = append(v.Messages, v.PeerName+" did not take its draft: "+err.Error())
			for _, m := range resp.Messages {
				v.Messages = append(v.Messages, v.PeerName+": "+m)
			}
			s.render(w, "form", v)
			return
		}
		v.PeerSaved = resp.Path
	}
	path, err := s.writeDraft(b0)
	if err != nil {
		v.Valid = false
		v.Messages = []string{"could not save: " + err.Error()}
		s.render(w, "form", v)
		return
	}
	v.Saved = path
	s.render(w, "saved", v)
}

// sendPeer hands the paired peer its draft and records the outcome: ok or failed with the peer's short error text (never the draft, never the messages that
// quote it), and the step peer-saved on success (R-WEB-41, R-WEB-42).
func (s *Server) sendPeer(yaml []byte) (DraftResp, error) {
	l := s.pair.Link()
	resp, err := l.Send(yaml)
	if err != nil {
		s.opt.Activity.Event("peer-draft-sent", "peer", l.Info.Name, "result", "failed", "error", err.Error(), "messages", strconv.Itoa(len(resp.Messages)))
		return resp, err
	}
	s.opt.Activity.Event("peer-draft-sent", "peer", l.Info.Name, "path", resp.Path, "result", "ok")
	s.opt.Activity.Step(StepPeerSaved, resp.Path)
	return resp, nil
}

// DraftSaved reports that a draft was written on this node, and by which peer when a peer sent it (R-WEB-40).
func (s *Server) DraftSaved() (by string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.savedBy, s.savedOK
}

// writeDraft writes gateway.yml to the local folder (R-WEB-7) and reports the save to Run.
func (s *Server) writeDraft(b []byte) (string, error) { return s.writeDraftBy(b, "") }

// writeDraftBy is writeDraft for a draft a paired node sent.
func (s *Server) writeDraftBy(b []byte, by string) (string, error) {
	if err := managed.Refuse(os.Getenv("DMZ_ROOT"), "save"); err != nil { // R-CLI-57
		return "", err
	}
	path := filepath.Join(s.opt.OutDir, "gateway.yml")
	if err := writeNew(path, b); err != nil {
		return "", err
	}
	s.mu.Lock()
	fp := s.fp
	s.savedOK, s.savedBy = true, by
	s.mu.Unlock()
	who := "self"
	if by != "" {
		who = by
	}
	s.opt.Activity.Event("draft-saved", "path", path, "by", who)
	s.opt.Activity.Step(StepDraftSaved, path)
	select {
	case s.saved <- Saved{Path: path, Fingerprint: fp, By: by}:
	default:
	}
	return path, nil
}

// writeNew writes the draft to the local folder. An existing file is replaced only after it is copied aside.
func writeNew(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".previous", old, 0o600); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gateway.yml.tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
