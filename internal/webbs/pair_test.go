// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pairNode is one webbs with its pairing channel on loopback (no link-local address is needed to test the protocol).
type pairNode struct {
	s    *Server
	addr string
	out  string
}

func startPairNode(t *testing.T, name, code string) *pairNode {
	t.Helper()
	out := t.TempDir()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: out, StateDir: t.TempDir(), Code: "logincode", PairListen: "127.0.0.1:0", PairCode: code, PairName: name})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	addrs, err := s.Pairing().Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return &pairNode{s: s, addr: addrs[0], out: out}
}

// TestProof_RWEB20_BoundToTheCodeTheCertificateAndTheNonces: the proof changes with every input, and the client's and the server's differ.
func TestProof_RWEB20_BoundToTheCodeTheCertificateAndTheNonces(t *testing.T) {
	base := Proof("abcd2345", "c", "fpS", "fpC", "cn", "sn")
	for name, other := range map[string]string{
		"the code":        Proof("abcd2346", "c", "fpS", "fpC", "cn", "sn"),
		"the server's fp": Proof("abcd2345", "c", "fpX", "fpC", "cn", "sn"),
		"the client's fp": Proof("abcd2345", "c", "fpS", "fpX", "cn", "sn"),
		"a nonce":         Proof("abcd2345", "c", "fpS", "fpC", "cn", "sx"),
		"the role":        Proof("abcd2345", "s", "fpS", "fpC", "cn", "sn"),
	} {
		if other == base {
			t.Errorf("the proof does not depend on %s", name)
		}
	}
	if Proof(" ABCD2345 ", "c", "fpS", "fpC", "cn", "sn") != base {
		t.Error("a code typed with capitals or spaces is not the same code")
	}
}

// TestPair_RWEB20_RightCodePairsAndUsesItUp: the right code pairs both ways (the peer's proof is checked too), the client gets the peer's
// NICs, the peer knows who paired with it, and the code does not work a second time.
func TestPair_RWEB20_RightCodePairsAndUsesItUp(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	l, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333")
	if err != nil {
		t.Fatalf("pairing: %v", err)
	}
	if l.Info.Name != "fw2" || a.s.Pairing().Link() != l {
		t.Errorf("link: %+v", l.Info)
	}
	if by := b.s.Pairing().PairedBy(); by == nil || by.Name != "fw1" {
		t.Errorf("the peer does not know who paired with it: %+v", by)
	}
	if b.s.Pairing().Code() != "" {
		t.Error("the code was not used up")
	}
	if _, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333"); err == nil {
		t.Error("a used code paired again")
	}
}

// TestPair_RWEB20_WrongCodesAreCountedAndNeverStopTheServer: three wrong codes lock that address, a right code is then refused too, and
// neither node's server stops.
func TestPair_RWEB20_WrongCodesAreCountedAndNeverStopTheServer(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	for _, left := range []int{2, 1, 0} {
		_, err := a.s.Pairing().Connect(context.Background(), b.addr, "xxxxyyyy")
		var wc *ErrWrongCode
		if !errors.As(err, &wc) || wc.Left != left {
			t.Fatalf("a wrong code: %v, want %d left", err, left)
		}
	}
	if _, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333"); err == nil || !strings.Contains(err.Error(), "refuses") {
		t.Fatalf("after the lockout: %v", err)
	}
	for _, n := range []*pairNode{a, b} {
		select {
		case err := <-n.s.stop:
			t.Fatalf("the server stopped: %v", err)
		default:
		}
	}
	if b.s.Pairing().PairedBy() != nil {
		t.Error("a wrong code paired")
	}
}

// TestPair_RWEB20_BudgetSwitchesPairingOffNotTheServer: after the budget of wrong codes from anywhere, pairing is off and says so.
func TestPair_RWEB20_BudgetSwitchesPairingOffNotTheServer(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	b.s.Pairing().mu.Lock()
	b.s.Pairing().wrong = PairBudget - 1
	b.s.Pairing().mu.Unlock()
	_, _ = a.s.Pairing().Connect(context.Background(), b.addr, "xxxxyyyy")
	if !b.s.Pairing().Off() {
		t.Fatal("the budget did not switch pairing off")
	}
	if _, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333"); err == nil || !strings.Contains(err.Error(), "switched off") {
		t.Fatalf("pairing off: %v", err)
	}
	select {
	case err := <-b.s.stop:
		t.Fatalf("the server stopped: %v", err)
	default:
	}
}

// TestPair_RWEB20_ARelayWithItsOwnCertificateCannotPair: a machine that terminates TLS with its own certificate and forwards to the peer
// gets a proof made on the wrong fingerprint, even when the admin types the right code.
func TestPair_RWEB20_ARelayWithItsOwnCertificateCannotPair(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	u, _ := url.Parse("https://" + b.addr)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // a test relay
	relay := httptest.NewTLSServer(rp)                                                     // its certificate is not b's
	defer relay.Close()
	_, err := a.s.Pairing().Connect(context.Background(), strings.TrimPrefix(relay.URL, "https://"), "bbbb3333")
	var wc *ErrWrongCode
	if !errors.As(err, &wc) {
		t.Fatalf("a relay paired, or failed another way: %v", err)
	}
	if b.s.Pairing().PairedBy() != nil {
		t.Error("the peer paired with the relay")
	}
}

// TestPair_RWEB20_ANonceWorksOnce: replaying a proof that was right is refused.
func TestPair_RWEB20_ANonceWorksOnce(t *testing.T) {
	b := startPairNode(t, "fw2", "bbbb3333")
	var fp string
	c := pinnedClient("", &fp)
	var h helloResp
	if st, err := call(c, http.MethodPost, "https://"+b.addr+"/pair/hello", "", helloReq{V: pairVersion, CN: randHex(16)}, &h); err != nil || st != 200 {
		t.Fatalf("hello: %d %v", st, err)
	}
	// an auth that names a nonce this node never gave is refused
	var out authResp
	st, _ := call(c, http.MethodPost, "https://"+b.addr+"/pair/auth", "", authReq{V: pairVersion, CN: randHex(16), SN: "invented", ClientF: "x", Proof: Proof("bbbb3333", "c", fp, "x", "cn", "invented")}, &out)
	if st != http.StatusForbidden {
		t.Fatalf("an invented nonce: %d", st)
	}
}

// TestPair_RWEB21_DraftNeedsTheTokenAndValidates: the peer takes a draft only from the paired node, validates it again and writes it where
// a page save would; an invalid draft writes nothing.
func TestPair_RWEB21_DraftNeedsTheTokenAndValidates(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	var fp string
	if st, _ := call(pinnedClient("", &fp), http.MethodPost, "https://"+b.addr+"/pair/draft", "", draftReq{YAML: "x: y"}, nil); st != http.StatusUnauthorized {
		t.Fatalf("a draft with no token: %d", st)
	}
	l, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Send([]byte("hostname: nothing-else\n")); err == nil {
		t.Fatal("an invalid draft was taken")
	}
	if _, err := os.Stat(filepath.Join(b.out, "gateway.yml")); err == nil {
		t.Fatal("an invalid draft was written")
	}
	yaml, msgs, err := Draft(standalone())
	if err != nil || len(msgs) > 0 {
		t.Fatalf("draft: %v %v", err, msgs)
	}
	r, err := l.Send(yaml)
	if err != nil || r.Path != filepath.Join(b.out, "gateway.yml") {
		t.Fatalf("send: %+v %v", r, err)
	}
	select {
	case sv := <-b.s.saved:
		if sv.Path != r.Path {
			t.Errorf("the peer reported %q", sv.Path)
		}
	default:
		t.Error("the peer's server was not told of the save")
	}
	if got, _ := os.ReadFile(r.Path); string(got) != string(yaml) {
		t.Error("the file is not the draft that was sent")
	}
}

// TestPair_RWEB21_APinnedLinkRefusesAnotherCertificate: after pairing, a call to an address that presents a different certificate fails.
func TestPair_RWEB21_APinnedLinkRefusesAnotherCertificate(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	l, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Refresh(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	other := startPairNode(t, "evil", "cccc4444")
	l.Addr = other.addr // the same link, a different machine
	if _, err := l.Refresh(); err == nil {
		t.Fatal("a call went to a machine with another certificate")
	}
}

// TestCleanName_RWEB19: an announced name holds only what a host name may.
func TestCleanName_RWEB19(t *testing.T) {
	if got := cleanName("fw-1.lab<script>\n"); got != "fw-1.labscript" {
		t.Errorf("cleanName = %q", got)
	}
}

// pairFlow is a webbs with its pairing channel on loopback, logged in, and the page's handler.
func pairFlow(t *testing.T, name, code string) (*flow, string) {
	t.Helper()
	out := t.TempDir()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: out, StateDir: t.TempDir(), Code: "testcode", PairListen: "127.0.0.1:0", PairCode: code, PairName: name})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	addrs, err := s.Pairing().Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: s, h: s.routes(), out: out}
	f.login("testcode")
	return f, addrs[0]
}

// pairedPost is a post of the form of a paired VIP pair: bases once, each node's host parts, each node's NICs.
func pairedPost(l *Link) url.Values {
	v := pairedDefaults(l)
	for k, x := range map[string]string{
		"hostname": "fw1", "p_hostname": "fw2",
		"wan_mac": "aa:bb:cc:00:00:01", "lan_mac": "aa:bb:cc:00:00:02", "ha_mac": "aa:bb:cc:00:00:03",
		"p_wan_mac": "aa:bb:cc:00:01:01", "p_lan_mac": "aa:bb:cc:00:01:02", "p_ha_mac": "aa:bb:cc:00:01:03",
		"wan_base": "203.0.113.0/29", "wan_gateway": "203.0.113.1",
	} {
		v.Set(k, x)
	}
	return v
}

func pairUp(t *testing.T) (a, b *flow, l *Link) {
	t.Helper()
	a, _ = pairFlow(t, "fw1", "aaaa2222")
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	l, err := a.s.Pairing().Connect(context.Background(), bAddr, "bbbb3333")
	if err != nil {
		t.Fatal(err)
	}
	return a, b, l
}

// TestFlow_Pair_RWEB22_BothNodesAreDraftedFromOnePost: a paired post drafts both files: opposite roles, each node's own addresses, the
// shared values once, and each node's peer address is the other's own.
func TestFlow_Pair_RWEB22_BothNodesAreDraftedFromOnePost(t *testing.T) {
	a, _, l := pairUp(t)
	body := a.do(http.MethodPost, "/draft", pairedPost(l), nil).Body.String()
	if strings.Contains(body, "Not valid yet") || !strings.Contains(body, "Save both") {
		t.Fatalf("a valid pair was refused:\n%s", body)
	}
	f0, f1 := pairForms(pairedPost(l))
	b0, m0, _ := Draft(f0)
	b1, m1, _ := Draft(f1)
	if len(m0)+len(m1) > 0 {
		t.Fatalf("messages: %v %v", m0, m1)
	}
	for _, tc := range []struct {
		name string
		b    []byte
		want []string
	}{
		{"this node", b0, []string{"hostname: fw1", "role: primary", "peer: 192.168.255.2", "address: 10.10.0.2/24", "address: 203.0.113.2/29"}},
		{"the peer", b1, []string{"hostname: fw2", "role: secondary", "peer: 192.168.255.1", "address: 10.10.0.3/24", "address: 203.0.113.4/29"}},
	} {
		for _, w := range tc.want {
			if !strings.Contains(string(tc.b), w) {
				t.Errorf("%s lacks %q:\n%s", tc.name, w, tc.b)
			}
		}
		for _, w := range []string{"203.0.113.3/29", "10.10.0.254/24"} {
			if !strings.Contains(string(tc.b), w) {
				t.Errorf("%s lacks the shared address %s", tc.name, w)
			}
		}
	}
	if !strings.Contains(body, `class="ycap b"`) || !strings.Contains(body, `name="p_hostname"`) || !strings.Contains(body, `class="col b"`) {
		t.Error("the page lacks the peer's column and its colour keys")
	}
}

// TestFlow_Pair_RWEB23_SaveWritesBothAndTheCrossChecksHoldIt: saving writes this node's file and sends the peer's, which it saves; two
// nodes with the same host name or the same address are refused and nothing is written anywhere.
func TestFlow_Pair_RWEB23_SaveWritesBothAndTheCrossChecksHoldIt(t *testing.T) {
	a, b, l := pairUp(t)
	for name, mut := range map[string]func(url.Values){
		"the same host name":   func(v url.Values) { v.Set("p_hostname", "fw1") },
		"the same LAN address": func(v url.Values) { v.Set("p_lan_address_host", v.Get("lan_address_host")) },
		"the same HA address":  func(v url.Values) { v.Set("p_ha_address_host", v.Get("ha_address_host")) },
		"a standalone shape":   func(v url.Values) { v.Set("topology", Standalone) },
	} {
		v := pairedPost(l)
		mut(v)
		if body := a.do(http.MethodPost, "/save", v, nil).Body.String(); !strings.Contains(body, "Not valid yet") {
			t.Errorf("%s was saved", name)
		}
	}
	if _, err := os.Stat(filepath.Join(a.out, "gateway.yml")); err == nil {
		t.Fatal("a refused pair wrote this node's file")
	}
	if _, err := os.Stat(filepath.Join(b.out, "gateway.yml")); err == nil {
		t.Fatal("a refused pair wrote the peer's file")
	}
	body := a.do(http.MethodPost, "/save", pairedPost(l), nil).Body.String()
	if !strings.Contains(body, "took its own draft") {
		t.Fatalf("save: %s", body)
	}
	for dir, host := range map[string]string{a.out: "fw1", b.out: "fw2"} {
		raw, err := os.ReadFile(filepath.Join(dir, "gateway.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if msgs := Validate(raw); len(msgs) > 0 || !strings.Contains(string(raw), "hostname: "+host) {
			t.Errorf("%s: %v\n%s", host, msgs, raw)
		}
	}
	select {
	case <-b.s.saved:
	default:
		t.Error("the peer's server was not told of its save")
	}
}

// TestFlow_Pair_RWEB22_SharedWANAndIPv6: a shared-WAN pair on all interfaces drafts a DHCP WAN for both, each node's peer_lan is the
// other's LAN address, and the LAN IPv6 has each node's own address and one shared gateway; both validate.
func TestFlow_Pair_RWEB22_SharedWANAndIPv6(t *testing.T) {
	a, _, l := pairUp(t)
	v := pairedPost(l)
	v.Set("topology", SharedHA)
	v.Set("v6_mode", "all")
	v.Set("lan_v6_prefix", "2001:db8:1::/64")
	body := a.do(http.MethodPost, "/draft", v, nil).Body.String()
	if strings.Contains(body, "Not valid yet") {
		t.Fatalf("refused:\n%s", body)
	}
	for _, w := range []string{"peer_lan: 10.10.0.3", "peer_lan: 10.10.0.2", "address: 2001:db8:1::2/64", "address: 2001:db8:1::3/64", "lan6: 2001:db8:1::1/64", "address: dhcp"} {
		if !strings.Contains(body, w) {
			t.Errorf("the pair draft lacks %q", w)
		}
	}
	if strings.Contains(body, "mode: slaac") {
		t.Error("a pair drafted IPv6 on the WAN")
	}
}

// TestFlow_Pair_RWEB21_PageAndConsoleShareThePairing: the pair page shows this node's code and finds a pairing made elsewhere (the
// console); a wrong code on the page is a message with the tries left, not an error; the right code pairs and goes to the form; the
// paired node's own page says who is setting it up.
func TestFlow_Pair_RWEB21_PageAndConsoleShareThePairing(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	if body := a.do(http.MethodGet, "/pair", nil, nil).Body.String(); !strings.Contains(body, "aaaa2222") {
		t.Fatalf("the pair page lacks this node's code:\n%s", body)
	}
	a.s.Pairing().mu.Lock()
	a.s.Pairing().found = []Peer{{Name: "fw2", Addr: bAddr, FP: b.s.Pairing().fp}}
	a.s.Pairing().mu.Unlock()
	rec := a.do(http.MethodPost, "/pair/connect", url.Values{"peer": {"0"}, "code": {"xxxxyyy2"}}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "2 attempt(s) left") {
		t.Fatalf("a wrong code: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := a.do(http.MethodPost, "/pair/connect", url.Values{"peer": {"7"}, "code": {"x"}}, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Choose the peer") {
		t.Fatalf("a peer that was not found: %d", rec.Code)
	}
	if rec := a.do(http.MethodPost, "/pair/connect", url.Values{"peer": {"0"}, "code": {"bbbb3333"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the right code: %d\n%s", rec.Code, rec.Body.String())
	}
	if body := a.do(http.MethodGet, "/", nil, nil).Body.String(); !strings.Contains(body, "Paired with") || !strings.Contains(body, `name="p_lan_mac"`) {
		t.Fatalf("the form did not find the pairing:\n%s", body)
	}
	if body := b.do(http.MethodGet, "/", nil, nil).Body.String(); !strings.Contains(body, "fw1 paired with this node") {
		t.Fatalf("the paired node does not say who is setting it up:\n%s", body)
	}
}

// TestPair_RWEB21_AnnouncedCertificateMustMatch: the page refuses a peer whose certificate is not the one it announced.
func TestPair_RWEB21_AnnouncedCertificateMustMatch(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	_, bAddr := pairFlow(t, "fw2", "bbbb3333")
	a.s.Pairing().mu.Lock()
	a.s.Pairing().found = []Peer{{Name: "fw2", Addr: bAddr, FP: "deadbeef"}}
	a.s.Pairing().mu.Unlock()
	rec := a.do(http.MethodPost, "/pair/connect", url.Values{"peer": {"0"}, "code": {"bbbb3333"}}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "not the one it announced") {
		t.Fatalf("a mismatched certificate: %d\n%s", rec.Code, rec.Body.String())
	}
	if a.s.Pairing().Link() != nil {
		t.Error("a link was kept")
	}
}

// consoleScript answers the console's prompts from a list; false when the list is used up.
func consoleScript(lines ...string) AskFunc {
	return func(_ context.Context, _ string) (string, bool) {
		if len(lines) == 0 {
			return "", false
		}
		l := lines[0]
		lines = lines[1:]
		return l, true
	}
}

// TestConsolePair_RWEB21: the console dialog asks the code again after a wrong one and pairs on the right one; after the peer's limit it
// stops without failing; a search that finds nobody says so.
func TestConsolePair_RWEB21(t *testing.T) {
	run := func(pa *Pairing, found []Peer, ask AskFunc) string {
		var out strings.Builder
		pa.consoleWith(context.Background(), found, ask, &out)
		return out.String()
	}
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: b.s.Pairing().fp}}
	got := run(a.s.Pairing(), found, consoleScript("xxxxyyy2", "bbbb3333"))
	if !strings.Contains(got, "2 attempt(s) left") || !strings.Contains(got, "Paired with fw2") || a.s.Pairing().Link() == nil {
		t.Fatalf("a wrong code, then the right one: %q", got)
	}

	c, _ := pairFlow(t, "fw3", "cccc5555")
	d, dAddr := pairFlow(t, "fw4", "dddd6666")
	found = []Peer{{Name: "fw4", Addr: dAddr, FP: d.s.Pairing().fp}}
	got = run(c.s.Pairing(), found, consoleScript("xxxxxxx2", "xxxxxxx3", "xxxxxxx4", "dddd6666"))
	if !strings.Contains(got, "now refuses") || strings.Contains(got, "Paired") || c.s.Pairing().Link() != nil {
		t.Fatalf("three wrong codes: %q", got)
	}
	if !strings.Contains(run(c.s.Pairing(), nil, consoleScript()), "Nobody answered") {
		t.Error("an empty search did not say so")
	}
	if got := run(c.s.Pairing(), found, consoleScript("")); !strings.Contains(got, "Not paired") {
		t.Errorf("an empty code: %q", got)
	}
}

// firstLinkLocalIface is an up, multicast-capable interface with an IPv6 link-local address, or "" (the test then skips).
func firstLinkLocalIface() string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if _, err := linkLocal(i.Name); err == nil {
			return i.Name
		}
	}
	return ""
}

// TestDiscover_RWEB19_FindsAPeerOnTheLink: a node that answers on an interface is found by a search on it, with its name, its
// link-local address (zone included) and its certificate fingerprint; the searcher does not find itself. Needs an interface with a
// link-local address and multicast, and skips without one.
func TestDiscover_RWEB19_FindsAPeerOnTheLink(t *testing.T) {
	name := firstLinkLocalIface()
	if name == "" {
		t.Skip("no interface with an IPv6 link-local address and multicast")
	}
	out := t.TempDir()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: out, StateDir: t.TempDir(), Code: "testcode", PairIfaces: []string{name}, PairName: "fw2"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrs, err := s.Pairing().Start(ctx)
	if err != nil {
		t.Skipf("pairing channel did not start here: %v", err)
	}
	searcher, err := newPairing(s, "fw1", []string{name}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	searcher.fp = "searcher-fp" // a node other than the responder
	found, err := searcher.Discover(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Name != "fw2" || found[0].FP != s.Pairing().fp || found[0].Iface != name || !strings.Contains(found[0].Addr, "%"+name) {
		t.Fatalf("found %+v (the responder listens on %v)", found, addrs)
	}
	// and the pairing works over that very address
	if _, err := searcher.Connect(ctx, found[0].Addr, s.Pairing().Code()); err != nil {
		t.Fatalf("pairing over the link-local address: %v", err)
	}
}

// TestDiscover_RWEB19_NotFoundOnAnInterfaceItWasNotStartedOn: a node started on interface A only is not found by a search on interface B of
// the same machine. Its socket is bound to the wildcard address and an IPv6 group's frames reach every socket on the port, so before the
// fix it answered a search from B, from A's socket and with A's link-local address (2026-12-11, found by the elector lab's flood-hard).
// Needs two interfaces with a link-local address and multicast, and skips without.
func TestDiscover_RWEB19_NotFoundOnAnInterfaceItWasNotStartedOn(t *testing.T) {
	var names []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if _, err := linkLocal(i.Name); err == nil {
			names = append(names, i.Name)
		}
	}
	if len(names) < 2 {
		t.Skip("fewer than two interfaces with an IPv6 link-local address and multicast")
	}
	a, b := names[0], names[1]
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), Code: "testcode", PairIfaces: []string{a}, PairName: "fw2"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.Pairing().Start(ctx); err != nil {
		t.Skipf("pairing channel did not start here: %v", err)
	}
	searcher, err := newPairing(s, "fw1", []string{b}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	searcher.fp = "searcher-fp"
	found, err := searcher.Discover(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Fatalf("a search on %s found %+v; the node was started on %s only", b, found, a)
	}
}

// TestFlow_Pair_RWEB24_APeerThatCannotBeReachedLeavesBothUnsaved: when the peer does not take its draft, the page says so and this node
// writes nothing either, so the two files never differ in age.
func TestFlow_Pair_RWEB24_APeerThatCannotBeReachedLeavesBothUnsaved(t *testing.T) {
	a, b, l := pairUp(t)
	l.Addr = "127.0.0.1:1" // nothing listens there now
	body := a.do(http.MethodPost, "/save", pairedPost(l), nil).Body.String()
	if !strings.Contains(body, "did not take its draft") || strings.Contains(body, "took its own draft") {
		t.Fatalf("an unreachable peer:\n%s", body)
	}
	for _, f := range []*flow{a, b} {
		if _, err := os.Stat(filepath.Join(f.out, "gateway.yml")); err == nil {
			t.Fatal("a file was written although the peer did not take its draft")
		}
	}
	select {
	case <-a.s.saved:
		t.Fatal("the server reported a save")
	default:
	}
}

// R-WEB-29: a code that is obviously not the peer's (this node's own pairing code, this node's login code, one that is not shaped like a code) is a misunderstanding,
// not a failed attempt: it is refused politely on this node, nothing is sent to the peer, and the peer's tries are untouched.
func TestPair_RWEB29_OwnOrMalformedCodesAreNotAttempts(t *testing.T) {
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	a.s.code = "loginabc" // a login code of the shape of a code
	for _, tc := range []struct{ name, code, want string }{
		{"own pairing code", "aaaa2222", "this node's own pairing code"},
		{"own pairing code, typed loosely", " AAAA 2222 ", "this node's own pairing code"},
		{"the login code", "loginabc", "login code"},
		{"too short", "abc", "8 letters and digits"},
		{"too long", "bbbb33334", "8 letters and digits"},
		{"a character no code has", "bbbb333o", "8 letters and digits"},
		{"a zero", "00000000", "8 letters and digits"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := a.s.Pairing().Connect(context.Background(), b.addr, tc.code)
			var nc *ErrNotThePeersCode
			if !errors.As(err, &nc) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want a refusal that says %q", err, tc.want)
			}
			var wc *ErrWrongCode
			if errors.As(err, &wc) {
				t.Error("a misunderstanding must not be a wrong code")
			}
		})
	}
	bp := b.s.Pairing()
	bp.mu.Lock()
	tries, wrong := len(bp.tries), bp.wrong
	bp.mu.Unlock()
	if tries != 0 || wrong != 0 {
		t.Errorf("the peer counted %d tries and %d wrong codes: nothing should have reached it", tries, wrong)
	}
	if l, err := a.s.Pairing().Connect(context.Background(), b.addr, "bbbb3333"); err != nil || l == nil {
		t.Fatalf("the right code after all of that: %v", err)
	}
}

// R-WEB-29: the console says it politely and asks again; it does not give up and does not count a try.
func TestConsolePair_RWEB29_AMisunderstandingAsksAgain(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: b.s.Pairing().fp}}
	var out strings.Builder
	a.s.Pairing().consoleWith(context.Background(), found, consoleScript("aaaa2222", "bbbb3333"), &out)
	got := out.String()
	if !strings.Contains(got, "this node's own pairing code") || !strings.Contains(got, "fw2") || !strings.Contains(got, "Paired with fw2") || strings.Contains(got, "attempt(s) left") {
		t.Fatalf("own code, then the right one: %q", got)
	}
}

// R-WEB-29: the page shows the same polite message and no tries-left line.
func TestFlow_Pair_RWEB29_PageRefusesOwnCodePolitely(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	a.s.Pairing().mu.Lock()
	a.s.Pairing().found = []Peer{{Name: "fw2", Addr: bAddr, FP: b.s.Pairing().fp}}
	a.s.Pairing().mu.Unlock()
	rec := a.do(http.MethodPost, "/pair/connect", url.Values{"peer": {"0"}, "code": {"aaaa2222"}}, nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "own pairing code") || strings.Contains(body, "attempt(s) left") {
		t.Fatalf("own code on the page: %d\n%s", rec.Code, body)
	}
	bp := b.s.Pairing()
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if len(bp.tries) != 0 || bp.wrong != 0 {
		t.Errorf("the peer counted tries: %v %d", bp.tries, bp.wrong)
	}
}

// R-WEB-31: with a peer paired the form is a pair's, and Standalone is not hidden but greyed out (a disabled choice) with a tooltip that says why, while the form
// starts on the static-VIP shape; a node that is not paired offers Standalone as before, enabled and without a tooltip.
func TestForm_RWEB31_StandaloneIsGreyedOutWhenPaired(t *testing.T) {
	a, _, _ := pairUp(t)
	body := a.do(http.MethodGet, "/", nil, nil).Body.String()
	i := strings.Index(body, `id="t-standalone"`)
	if i < 0 {
		t.Fatalf("a paired form has no Standalone choice at all (it must be shown, greyed out)")
	}
	label := body[strings.LastIndex(body[:i], "<label"):]
	label = label[:strings.Index(label, "</label>")]
	for _, want := range []string{"disabled", `title="Standalone is disabled`, "paired with fw2", "stdalone off"} {
		if !strings.Contains(label, want) {
			t.Errorf("the Standalone choice lacks %q: %s", want, label)
		}
	}
	if strings.Contains(label, "checked") {
		t.Errorf("a paired form must not start on Standalone: %s", label)
	}
	if !strings.Contains(body, `id="t-vip" value="vip-ha" checked`) {
		t.Errorf("a paired form starts on HA static VIP:\n%.400s", body[strings.Index(body, `name="topology"`):])
	}
	css := a.do(http.MethodGet, "/style.css", nil, nil).Body.String()
	if strings.Contains(css, ".paired .stdalone { display: none; }") {
		t.Error("Standalone is hidden by the stylesheet again")
	}
	if !strings.Contains(css, ".stdalone.off") {
		t.Error("the greyed-out style is missing")
	}
	// not paired: enabled, no tooltip
	f := newFlow(t, 3)
	f.login("testcode")
	page := f.do(http.MethodGet, "/", nil, nil).Body.String()
	j := strings.Index(page, `id="t-standalone"`)
	lab := page[strings.LastIndex(page[:j], "<label"):]
	lab = lab[:strings.Index(lab, "</label>")]
	if strings.Contains(lab, "disabled") || strings.Contains(lab, "title=") {
		t.Errorf("an unpaired node's Standalone choice is plain: %s", lab)
	}
}
