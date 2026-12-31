// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/seal"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// Files on each node.
const (
	TokenFile   = "/etc/dmz/peer/api.token" // admin.peer.api_token_file: the token this node uses toward its peer (per node, R-SEC-47)
	TokensPath  = "/etc/dmz/api-tokens.json"
	CertFile    = "/etc/dmz/api.crt"
	KeyFile     = "/etc/dmz/api.key"
	SealContext = "dmzd/ha/peer-setup/v1"
	// CASealContext is the seal context of the pair CA the primary sends the secondary (R-API-18).
	CASealContext = "dmzd/ha/pair-ca/v1"
	maxSkew       = 10 * time.Minute
)

// Local is this node, in-process.
type Local struct{ C *cli.Ctx }

func sha256hex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func (l *Local) model() (*model.Model, []byte, error) {
	b, err := config.ReadFile(l.C.ConfigPath(nil))
	if err != nil {
		return nil, nil, err
	}
	m, err := resolve(b)
	return m, b, err
}

func resolve(b []byte) (*model.Model, error) {
	v, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	return model.Resolve(v)
}

// pin is the peer's pair public key in force (ha.peer_key, else the stored pin).
func (l *Local) pin(m *model.Model) string {
	if m.Ha == nil {
		return ""
	}
	return pairing.EffectivePin(m.Ha.PeerKey, pairing.LoadPin(l.C.RP(paths.HAPeerPin)))
}

// daemon calls this node's daemon on its root socket; out may be nil. A non-2xx answer is an error with the daemon's message.
func (l *Local) daemon(ctx context.Context, method, path string, body []byte, out any) error {
	sock := l.C.Socket
	if sock == "" {
		return errors.New("the daemon is not running (no socket)")
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", sock)
	}}}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, _ := http.NewRequestWithContext(ctx, method, "http://dmzd"+path, rd)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("the daemon did not answer: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error  string   `json:"error"`
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(b, &e)
		if len(e.Errors) > 0 {
			e.Error += ": " + strings.Join(e.Errors, "; ")
		}
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return fmt.Errorf("%s %s: the daemon answered %d: %s", method, path, resp.StatusCode, e.Error)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (l *Local) Facts(ctx context.Context) (*Facts, error) {
	c := l.C
	f := &Facts{Version: version.Version}
	b, err := config.ReadFile(c.ConfigPath(nil))
	if err != nil {
		return nil, err
	}
	f.Doc = string(b)
	if sec, err := config.Sections(b, []string{"admin"}); err == nil {
		f.Admin = sec["admin"]
	}
	f.V6 = ipv6Of(b)
	m, err := resolve(b)
	if err != nil {
		f.DocErr = err.Error()
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			f.DocErr = strings.Join(ce.Errors, "; ")
		}
	} else {
		f.Hostname = m.Hostname
		if m.Ha != nil {
			f.Role = m.Ha.Role
			if m.Ha.Peer.IsValid() {
				f.HAPeer = m.Ha.Peer.String()
			}
			if m.Ha.Overlay != nil {
				f.UDPPorts = append(f.UDPPorts, m.Ha.Overlay.Port)
			}
			f.PeerPin = l.pin(m)
		}
		if len(m.Lans) > 0 && m.Lans[0].Addr != nil {
			f.OwnLAN = m.Lans[0].Addr.Addr.String()
		}
		for _, t := range m.Tunnels() {
			if t.ListenPort > 0 {
				f.UDPPorts = append(f.UDPPorts, t.ListenPort)
			}
		}
	}
	if st, err := os.ReadFile(c.RP(paths.HAStateFile)); err == nil {
		f.State = strings.TrimSpace(string(st))
	}
	if mt, err := os.ReadFile(c.RP(paths.HAMaintFile)); err == nil {
		f.Maint = strings.TrimSpace(string(mt)) == "1"
	}
	for _, h := range []string{paths.HAHeldFile, paths.HAHoldFile} { // a held node is in FAULT on purpose (R-HA-59)
		if b, err := os.ReadFile(c.RP(h)); err == nil && strings.TrimSpace(string(b)) == "1" {
			f.Held = true
		}
	}
	if _, pub, err := pairing.LoadKey(c.RP(paths.HAPairKey)); err == nil {
		f.PairPub = pub
	}
	var st struct {
		Pending *struct {
			ID string `json:"id"`
		} `json:"pending"`
	}
	if err := l.daemon(ctx, "GET", "/v1/status", nil, &st); err == nil {
		f.Daemon = true
		if st.Pending != nil {
			f.Pending = st.Pending.ID
		}
		var cv struct {
			Converged bool     `json:"converged"`
			Reasons   []string `json:"reasons"`
		}
		if err := l.daemon(ctx, "GET", "/v1/status/converged", nil, &cv); err == nil {
			f.Converged, f.Reasons = cv.Converged, cv.Reasons
		}
	}
	f.WG = c.ExecRaw(5*time.Second, apply.Cmd{Argv: []string{"wg", "--version"}}).Err == nil
	if h, err := api.ReadSyncHold(c.Root()); err == nil {
		f.SyncOff = h.Off
	}
	if tok, err := secretfiles.Read(c.RP(TokenFile), secretfiles.Policy{}); err == nil {
		f.TokenHash = sha256hex(string(tok))
	}
	f.Links, f.Handshake = l.devices()
	if rs, err := api.ReadSyncResults(c.Root()); err == nil {
		if k, ok := rs["keys"]; ok {
			f.KeysSync = "ok"
			if !k.OK {
				f.KeysSync = k.Cause
			}
		}
	}
	return f, nil
}

// devices are the live wgadm devices with their addresses and the last handshake of each.
func (l *Local) devices() (map[string][]string, map[string]int64) {
	links, hs := map[string][]string{}, map[string]int64{}
	r := l.C.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "-j", "addr", "show"}})
	var ifs []struct {
		Name  string `json:"ifname"`
		Addrs []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if r.Err == nil && json.Unmarshal([]byte(r.Stdout), &ifs) == nil {
		for _, i := range ifs {
			if !strings.HasPrefix(i.Name, "wgadm-") {
				continue
			}
			links[i.Name] = []string{}
			for _, a := range i.Addrs {
				links[i.Name] = append(links[i.Name], a.Local)
			}
		}
	}
	w := l.C.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"wg", "show", "all", "latest-handshakes"}})
	for _, ln := range strings.Split(w.Stdout, "\n") {
		if f := strings.Fields(ln); len(f) == 3 && strings.HasPrefix(f[0], "wgadm-") {
			n, _ := strconv.ParseInt(f[2], 10, 64)
			if n > hs[f[0]] {
				hs[f[0]] = n
			}
		}
	}
	return links, hs
}

// ipv6Of is every IPv6 address or prefix written anywhere in the document (the overlay's prefix must overlap none of them).
func ipv6Of(doc []byte) []string {
	var v any
	if yaml.Unmarshal(doc, &v) != nil {
		return nil
	}
	seen := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case string:
			s := strings.TrimSpace(x)
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
				seen[p.Masked().String()] = true
			} else if a, err := netip.ParseAddr(s); err == nil && a.Is6() && !a.Is4In6() {
				seen[a.WithZone("").String()] = true
			}
		}
	}
	walk(v)
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (l *Local) Prepare(ctx context.Context, r PrepareReq) (*Offer, error) {
	c := l.C
	m, _, err := l.model()
	if err != nil {
		return nil, err
	}
	fs := apply.OSFS{Root: c.Root(), NoChown: c.Root() != ""}
	if _, err := apply.EnsureAdminKeys(ctx, fs, c.Runner, c.Root() == ""); err != nil {
		return nil, err
	}
	// R-OVL-2, R-CLI-84 (Q-OVL-1): the node has one overlay key for every path; the map keeps one entry per path, the same key, as the wire has it
	k, err := os.ReadFile(c.RP(model.AdminPubFile))
	if err != nil {
		return nil, fmt.Errorf("the overlay public key: %v", err)
	}
	pub := Public{From: m.Hostname, WGKeys: map[string]string{}}
	for _, p := range r.Paths {
		pub.WGKeys[p] = strings.TrimSpace(string(k))
	}
	priv, _, err := pairing.LoadKey(c.RP(paths.HAPairKey))
	if err != nil {
		return nil, fmt.Errorf("this node's pair key: %v (dmzctl ha pair first)", err)
	}
	pin := l.pin(m)
	if pin == "" {
		return nil, errors.New("no pinned peer (dmzctl ha pair on both consoles first)")
	}
	// R-API-18, R-API-19 (Q-SEC-6): the pair CA. The primary makes it when the pair has none and seals it to the secondary; the secondary takes it
	// (or has the same one already); each node then has its own key's certificate issued by it, naming the overlay addresses it is about to get.
	off := &Offer{}
	ca, err := l.pairCA(m, r, priv, pin, off)
	if err != nil {
		return nil, err
	}
	var der []byte
	if ca != nil {
		var extra []netip.Addr
		for _, s := range r.Names {
			if a, err := netip.ParseAddr(s); err == nil {
				extra = append(extra, a)
			}
		}
		why, err := pairca.EnsureNodeCert(c.RP(CertFile), c.RP(KeyFile), ca, pairca.NodeNames(m).With(extra...), c.Now())
		if err != nil {
			return nil, fmt.Errorf("the API certificate from the pair CA: %v", err)
		}
		off.CertIssued = why
		cert, err := tls.LoadX509KeyPair(c.RP(CertFile), c.RP(KeyFile))
		if err != nil {
			return nil, fmt.Errorf("the API certificate: %v", err)
		}
		der = cert.Certificate[0]
	} else {
		var ip net.IP // the certificate's address, used only when one is made (the LAN listener's address, R-API-3)
		if len(m.Lans) > 0 && m.Lans[0].Addr != nil {
			ip = net.IP(m.Lans[0].Addr.Addr.AsSlice())
		}
		cert, err := api.EnsureCert(c.RP(CertFile), c.RP(KeyFile), ip)
		if err != nil {
			return nil, fmt.Errorf("the API certificate: %v", err)
		}
		der = cert.Certificate[0]
	}
	sum := sha256.Sum256(der)
	pub.CertSHA256 = hex.EncodeToString(sum[:])
	tk := &api.Tokens{Path: c.RP(TokensPath)}
	secret, created := "", false
	if r.Keep != "" {
		all, err := tk.List()
		if err != nil {
			return nil, err
		}
		for _, t := range all {
			if t.Scope == api.PeerScope && t.Hash == r.Keep {
				pub.TokenHash = t.Hash
			}
		}
	}
	if pub.TokenHash == "" { // made here, on the node that checks it, in-process: never printed, never in the journal (R-CLI-84)
		s, t, err := tk.Create("peer-"+r.PeerName, api.PeerScope)
		if err != nil {
			return nil, fmt.Errorf("the peer token: %v", err)
		}
		secret, pub.TokenHash, created = s, t.Hash, true
	}
	raw, _ := json.Marshal(payload{Public: pub, Token: secret, Nonce: r.Nonce, Issued: c.Now().Unix()})
	blob, err := seal.Seal(priv, pin, raw, []byte(SealContext))
	if err != nil {
		return nil, err
	}
	off.Public, off.Sealed, off.Created = pub, blob, created
	return off, nil
}

// caPayload is the pair CA as the primary seals it to the secondary (R-API-18): a common secret (R-SEC-47), sealed from the primary's pair key to
// the pinned secondary, bound to the run's nonce and time like the exchange.
type caPayload struct {
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Nonce  string `json:"nonce"`
	Issued int64  `json:"issued"`
}

// pairCA is the pair CA step of Prepare (R-API-18): on the primary the CA is made when there is none and sealed into off.CA; on the secondary the
// CA the primary sealed (r.CA) is opened and written when this node has none, kept when it is the same, and refused when this node has another one.
// It returns the CA to issue from, nil when the pair has none (a secondary asked without one: its self-signed certificate stays).
func (l *Local) pairCA(m *model.Model, r PrepareReq, priv, pin string, off *Offer) (*pairca.CA, error) {
	c := l.C
	if m.Ha != nil && m.Ha.IsPrimary() {
		ca, created, err := pairca.Ensure(c.Root(), m.Hostname, c.Now())
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(caPayload{Cert: string(ca.CertPEM), Key: string(ca.KeyPEM), Nonce: r.Nonce, Issued: c.Now().Unix()})
		blob, err := seal.Seal(priv, pin, raw, []byte(CASealContext))
		if err != nil {
			return nil, err
		}
		off.CA, off.CAFingerprint, off.CACreated = blob, ca.Fingerprint(), created
		return ca, nil
	}
	if len(r.CA) == 0 {
		if pairca.Exists(c.Root()) {
			return pairca.Load(c.Root())
		}
		return nil, nil
	}
	raw, err := seal.Open(priv, pin, r.CA, []byte(CASealContext))
	if err != nil {
		return nil, fmt.Errorf("the pair CA the other node sent is refused: %v", err)
	}
	var pl caPayload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return nil, err
	}
	if pl.Nonce != r.Nonce {
		return nil, errors.New("the pair CA the other node sent belongs to another run (nonce): refused")
	}
	if d := c.Now().Sub(time.Unix(pl.Issued, 0)); d > maxSkew || d < -maxSkew {
		return nil, fmt.Errorf("the pair CA the other node sent was issued %s away from this node's clock: refused (check both clocks)", d.Round(time.Second))
	}
	sent, err := pairca.Parse([]byte(pl.Cert), []byte(pl.Key))
	if err != nil {
		return nil, err
	}
	switch have, err := pairca.Load(c.Root()); {
	case err == nil && have.Fingerprint() == sent.Fingerprint():
	case err == nil:
		return nil, fmt.Errorf("this node has another pair CA (sha256 %s) than the primary (%s): it is not replaced; if the primary's is right, remove %s and %s here and run again",
			have.Fingerprint()[:16], sent.Fingerprint()[:16], pairca.CACertFile, pairca.CAKeyFile)
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	default:
		if err := pairca.Save(c.Root(), sent); err != nil {
			return nil, err
		}
		off.CACreated = true
	}
	off.CAFingerprint = sent.Fingerprint()
	return sent, nil
}

// payload is what one node seals to the other.
type payload struct {
	Public
	Token  string `json:"token,omitempty"` // empty when the other node keeps the one it has
	Nonce  string `json:"nonce"`
	Issued int64  `json:"issued"`
}

func (l *Local) Accept(_ context.Context, r AcceptReq) (*Public, error) {
	c := l.C
	m, _, err := l.model()
	if err != nil {
		return nil, err
	}
	priv, _, err := pairing.LoadKey(c.RP(paths.HAPairKey))
	if err != nil {
		return nil, fmt.Errorf("this node's pair key: %v", err)
	}
	raw, err := seal.Open(priv, l.pin(m), r.Sealed, []byte(SealContext))
	if err != nil {
		return nil, fmt.Errorf("what the other node sent is refused: %v", err)
	}
	var pl payload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return nil, err
	}
	if pl.Nonce != r.Nonce {
		return nil, errors.New("what the other node sent belongs to another run (nonce): refused")
	}
	if d := c.Now().Sub(time.Unix(pl.Issued, 0)); d > maxSkew || d < -maxSkew {
		return nil, fmt.Errorf("what the other node sent was issued %s away from this node's clock: refused (check both clocks)", d.Round(time.Second))
	}
	switch {
	case pl.Token != "":
		if sha256hex(pl.Token) != pl.TokenHash {
			return nil, errors.New("the token does not match its hash: refused")
		}
		if err := secretfiles.Write(secretfiles.KeyPeer, TokenFile, c.RP(TokenFile), []byte(pl.Token), true); err != nil {
			return nil, err
		}
	default:
		tok, err := secretfiles.Read(c.RP(TokenFile), secretfiles.Policy{})
		if err != nil || sha256hex(string(tok)) != pl.TokenHash {
			return nil, errors.New("the other node kept the token this node holds, but this node's token file holds another: run again")
		}
	}
	return &pl.Public, nil
}

func (l *Local) Plan(ctx context.Context, doc string) (*PlanResult, error) {
	var cp apply.ChangePlan
	if err := l.daemon(ctx, "POST", "/v1/plan", []byte(doc), &cp); err != nil {
		return nil, err
	}
	pr := &PlanResult{Hash: cp.Hash, Packages: cp.Packages, Removed: cp.Removed, Error: cp.Error}
	for _, f := range cp.Files {
		pr.Files = append(pr.Files, f.Path)
	}
	for _, s := range cp.Services {
		pr.Services = append(pr.Services, s.Action+" "+s.Name)
	}
	for _, d := range cp.Drops {
		pr.Drops = append(pr.Drops, fmt.Sprint(d))
	}
	return pr, nil
}

func (l *Local) Apply(ctx context.Context, r ApplyReq) (string, error) {
	body, _ := json.Marshal(api.ApplyRequest{Document: r.Doc, Hash: r.Hash, WindowMinutes: r.Window, Save: true})
	var out struct {
		Pending *struct {
			ID string `json:"id"`
		} `json:"pending"`
	}
	if err := l.daemon(ctx, "POST", "/v1/apply", body, &out); err != nil {
		return "", err
	}
	if out.Pending == nil {
		return "", errors.New("the daemon applied without a rollback window")
	}
	return out.Pending.ID, nil
}

func (l *Local) Confirm(ctx context.Context, id string) error {
	b, _ := json.Marshal(map[string]string{"id": id})
	return l.daemon(ctx, "POST", "/v1/confirm", b, nil)
}

func (l *Local) Rollback(ctx context.Context) error {
	return l.daemon(ctx, "POST", "/v1/rollback", nil, nil)
}

// peerClient is the hook the tests replace: the client toward the peer's API that doc's admin.peer describes.
var peerClient = func(l *Local, doc string) (*api.PeerClient, error) {
	m, err := resolve([]byte(doc))
	if err != nil {
		return nil, err
	}
	if m.Admin == nil || m.Admin.PeerAPI == nil {
		return nil, errors.New("the document has no admin.peer")
	}
	pa := m.Admin.PeerAPI
	tok, err := secretfiles.Read(l.C.RP(pa.TokenFile), secretfiles.Policy{})
	if err != nil {
		return nil, fmt.Errorf("the peer token: %w", err)
	}
	return &api.PeerClient{BaseURL: pa.URL, Token: string(tok), CertSHA256: pa.CertSHA256, CA: pairca.LoadPool(l.C.Root())}, nil
}

func (l *Local) Probe(ctx context.Context, doc string) (*ProbeResult, error) {
	pc, err := peerClient(l, doc)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var theirs, mine api.Shared
	if err := pc.Do(ctx, "GET", "/v1/sync/shared", nil, &theirs); err != nil {
		return nil, err
	}
	if err := l.daemon(ctx, "GET", "/v1/sync/shared", nil, &mine); err != nil {
		return nil, err
	}
	pr := &ProbeResult{InSync: mine.Digest == theirs.Digest}
	for _, z := range api.CompareZoneSets(mine.Zones, theirs.Zones) {
		pr.ZoneDiff = append(pr.ZoneDiff, strings.TrimSuffix(z.Zone+" "+z.Key, " "))
	}
	var tk, mk struct {
		Tunnels map[string]string `json:"tunnels"`
	}
	if err := pc.Do(ctx, "GET", "/v1/keys/public", nil, &tk); err != nil {
		return nil, err
	}
	if err := l.daemon(ctx, "GET", "/v1/keys/public", nil, &mk); err != nil {
		return nil, err
	}
	pr.KeysDiff = keysDiff(mk.Tunnels, tk.Tunnels)
	return pr, nil
}

// keysDiff names the tunnels whose public key digest differs or that one side lacks.
func keysDiff(a, b map[string]string) []string {
	var out []string
	for n, d := range a {
		switch e, ok := b[n]; {
		case !ok:
			out = append(out, n+" (only here)")
		case e != d:
			out = append(out, n+" (another key)")
		}
	}
	for n := range b {
		if _, ok := a[n]; !ok {
			out = append(out, n+" (only on the peer)")
		}
	}
	sort.Strings(out)
	return out
}

func (l *Local) Revoke(_ context.Context, r RevokeReq) (int, error) {
	tk := &api.Tokens{Path: l.C.RP(TokensPath)}
	all, err := tk.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, t := range all {
		if t.Scope == api.PeerScope && t.Name == "peer-"+r.PeerName && t.Hash != r.Keep {
			if err := tk.Revoke(t.ID); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

func (l *Local) Teardown(ctx context.Context, peerName string) error {
	links, _ := l.devices()
	for name := range links {
		if r := l.C.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "link", "del", "dev", name}}); r.Err != nil {
			return fmt.Errorf("ip link del %s: %v", name, r.Err)
		}
	}
	if _, err := l.Revoke(ctx, RevokeReq{PeerName: peerName}); err != nil {
		return err
	}
	if err := os.Remove(l.C.RP(TokenFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (l *Local) Doctor(_ context.Context) (*DoctorResult, error) {
	r := l.C.ExecRaw(3*time.Minute, apply.Cmd{Argv: []string{"dmzctl", "doctor"}})
	return &DoctorResult{Code: r.Code, Text: r.Stdout + r.Stderr}, nil
}

func (l *Local) Journal(_ context.Context) error {
	return journal.SwitchOn(l.C.Root(), l.C.Now(), "ha peer setup")
}
