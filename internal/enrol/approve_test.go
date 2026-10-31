// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func loadExample(t testing.TB, name string) (any, *model.Model) {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return doc, m
}

func str(s string) *string { return &s }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestAllocateIP checks the free-address allocation of the client tunnel.
// R-VPN-27
func TestAllocateIP_RVPN27(t *testing.T) {
	for _, c := range []struct {
		tunnel string
		used   []string
		want   string
		err    string
	}{
		{"10.99.0.1/24", nil, "10.99.0.2", ""},
		{"10.99.0.1/24", []string{"10.99.0.2", "10.99.0.3"}, "10.99.0.4", ""},
		{"10.99.0.1/24", []string{"10.99.0.3"}, "10.99.0.2", ""}, // fills gaps
		{"10.99.0.2/24", nil, "10.99.0.1", ""},                   // the gateway is not the first host
		{"172.31.1.1/30", nil, "172.31.1.2", ""},
		{"172.31.1.1/30", []string{"172.31.1.2"}, "", "tunnel subnet 172.31.1.0/30 is full"},
		{"10.0.0.1/29", []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"}, "", "tunnel subnet 10.0.0.0/29 is full"},
		{"10.0.0.0/31", nil, "10.0.0.1", ""},
		{"255.255.255.253/30", []string{"255.255.255.254"}, "", "tunnel subnet 255.255.255.252/30 is full"},
	} {
		var used []netip.Addr
		for _, u := range c.used {
			used = append(used, addr(u))
		}
		got, err := AllocateIP(netip.MustParsePrefix(c.tunnel), used)
		switch {
		case c.err != "" && (err == nil || err.Error() != c.err):
			t.Errorf("%s %v: err %v, want %q", c.tunnel, c.used, err, c.err)
		case c.err == "" && (err != nil || got.String() != c.want):
			t.Errorf("%s %v: %v %v, want %s", c.tunnel, c.used, got, err, c.want)
		}
	}
}

func docOf(t *testing.T, yaml string) any {
	t.Helper()
	d, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestFreeSubnet checks the pools (transit top down, tunnel and site bottom up), the used networks and the exhaustion error.
// R-VPN-27
func TestFreeSubnet_RVPN27(t *testing.T) {
	for _, c := range []struct {
		name, yaml string
		pool       netip.Prefix
		bits       int
		top        bool
		want, err  string
	}{
		{"top down avoids used", "vpn: {a: {transit: 10.99.255.252/30}}", TransitPool, 30, true, "10.99.255.248/30", ""},
		{"top down empty", "{}", TransitPool, 30, true, "10.99.255.252/30", ""},
		{"bottom up", "vpn: {a: {tunnels: [{name: t, address: 10.99.0.1/24}]}}", TunnelPool, 24, false, "10.99.1.0/24", ""},
		{"site pool skips peer remote_prefixes", "vpn: {a: {tunnels: [{name: t, address: 172.31.0.1/30, peers: [{name: p, remote_prefixes: [172.31.0.4/30]}]}]}}", SitePool, 30, false, "172.31.0.8/30", ""},
		{"lan and ha vip and secondary are used", "lan: {address: 10.99.0.9/24, secondary: [10.99.1.1/24]}\nha: {vip: {lan: 10.99.2.1/24}}", TunnelPool, 24, false, "10.99.3.0/24", ""},
		{"dhcp wan is skipped", "wan: {address: dhcp}", TransitPool, 30, false, "10.99.255.0/30", ""},
		{"unparsable skipped", "lan: {address: nonsense}", TransitPool, 30, false, "10.99.255.0/30", ""},
		{"exhausted", "lan: {address: 10.99.255.1/24}", TransitPool, 30, false, "", "no free /30 left in 10.99.255.0/24; pass the subnet explicitly"},
		{"lan given as a list is not read", "lan: [{address: 10.99.255.1/24}]", TransitPool, 30, false, "10.99.255.0/30", ""},
	} {
		got, err := FreeSubnet(docOf(t, c.yaml), c.pool, c.bits, c.top)
		switch {
		case c.err != "" && (err == nil || err.Error() != c.err):
			t.Errorf("%s: err %v, want %q", c.name, err, c.err)
		case c.err == "" && (err != nil || got.String() != c.want):
			t.Errorf("%s: %v %v, want %s", c.name, got, err, c.want)
		}
	}
}

// TestFreePort checks the first free listen port from 51820.
// R-VPN-27
func TestFreePort_RVPN27(t *testing.T) {
	d := docOf(t, "vpn: {a: {tunnels: [{name: x, listen_port: 51820}, {name: y, listen_port: 51821}, {name: z, listen_port: 51823}]}}")
	if got := FreePort(d, BasePort); got != 51822 {
		t.Errorf("port %d", got)
	}
	if got := FreePort(docOf(t, "{}"), BasePort); got != BasePort {
		t.Errorf("port %d", got)
	}
}

func rule(action, kind string, v any) model.Rule {
	return model.Rule{Action: action, Kind: kind, Value: v}
}

func TestAllowedIPs_RENR9(t *testing.T) {
	_, m := loadExample(t, "gateway-ha-vpn.yml")
	wgr0 := m.Tunnel("wgr0")
	for _, c := range []struct {
		name string
		p    model.Policy
		want []string
	}{
		{"split", model.Policy{Default: "deny", Rules: []model.Rule{rule("permit", "lan", nil)}}, []string{"10.99.0.0/24", "10.10.0.0/24", "10.10.1.0/24"}},
		{"net rule, deny ignored", model.Policy{Default: "deny", Rules: []model.Rule{rule("deny", "net", netip.MustParsePrefix("10.10.0.5/32")),
			rule("permit", "net", netip.MustParsePrefix("192.168.9.0/24"))}}, []string{"10.99.0.0/24", "192.168.9.0/24"}},
		{"tunnel rule", model.Policy{Default: "deny", Rules: []model.Rule{rule("permit", "tunnel", "branch1")}}, []string{"10.99.0.0/24", "172.31.1.2/32", "192.168.50.0/24"}},
		{"full internet", model.Policy{Default: "deny", Rules: []model.Rule{rule("permit", "internet", nil)}}, []string{"10.99.0.0/24", "0.0.0.0/0"}},
		{"port restricted internet is a full route", model.Policy{Default: "deny", Rules: []model.Rule{{Action: "permit", Kind: "internet", Proto: str("tcp"), Ports: [][2]int64{{443, 443}}}}}, []string{"10.99.0.0/24", "0.0.0.0/0"}},
		{"deny internet is not a route", model.Policy{Default: "deny", Rules: []model.Rule{rule("deny", "internet", nil)}}, []string{"10.99.0.0/24"}},
		{"default allow", model.Policy{Default: "allow"}, []string{"10.99.0.0/24", "10.10.0.0/24", "10.10.1.0/24", "172.31.1.2/32", "192.168.50.0/24"}},
		{"duplicates", model.Policy{Default: "deny", Rules: []model.Rule{rule("permit", "lan", nil), rule("permit", "lan", nil), rule("permit", "net", netip.MustParsePrefix("10.99.0.0/24"))}}, []string{"10.99.0.0/24", "10.10.0.0/24", "10.10.1.0/24"}},
	} {
		if got := AllowedIPs(m, wgr0, &c.p); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	m.Tunnel("branch1").Isolated = true
	if got := AllowedIPs(m, wgr0, &model.Policy{Default: "allow"}); len(got) != 3 {
		t.Errorf("an isolated tunnel is not routed under default allow: %v", got)
	}
}

type memStore struct {
	files map[string][]byte
	log   []string
}

func newStore() *memStore { return &memStore{files: map[string][]byte{}} }

func (s *memStore) Read(n string) ([]byte, error) {
	if d, ok := s.files[n]; ok {
		return d, nil
	}
	return nil, fs.ErrNotExist
}
func (s *memStore) Names() (out []string, _ error) {
	for n := range s.files {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}
func (s *memStore) Write(n string, d []byte) error { s.files[n] = d; return nil }
func (s *memStore) Remove(n string) error {
	delete(s.files, n)
	s.log = append(s.log, "rm "+n)
	return nil
}

const now = 1_800_000_000

func mustReq(t *testing.T, name, key, tunnel string, created int64) Request {
	t.Helper()
	r, err := NewRequest(name, key, tunnel, "", created)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestStoreRequest_RENR7(t *testing.T) {
	_, m := loadExample(t, "gateway-ha-vpn.yml")
	st := newStore()
	keyB := "+QaGoZrRW1Vvfp45Aejx6bVGxr040UOwzrwnGCTgcAE=" // branch1's key in the example
	other := strings.Repeat("B", 43) + "="

	r := mustReq(t, "newdev", other, "wgr0", now-10)
	got, warn, err := StoreRequest(st, m, r, now)
	if err != nil || warn != "" || got != r {
		t.Fatalf("store: %+v %q %v", got, warn, err)
	}
	if want := "{\n \"v\": 1,\n \"name\": \"newdev\",\n \"public_key\": \"" + other + "\",\n \"created\": 1799999990,\n \"tunnel\": \"wgr0\"\n}\n"; string(st.files["newdev"]) != want {
		t.Errorf("stored file:\n%s", st.files["newdev"])
	}
	// clamped on storing
	if _, _, err := StoreRequest(st, m, mustReq(t, "future", strings.Repeat("C", 43)+"=", "", now+99999), now); err != nil {
		t.Fatal(err)
	}
	if back, err := LoadRequest(st, "future", now, false); err != nil || back.Created != now {
		t.Errorf("clamped: %+v %v", back, err)
	}
	for _, c := range []struct {
		name string
		r    Request
		want string
	}{
		{"expired", mustReq(t, "old", strings.Repeat("D", 43)+"=", "", now-RequestTTL-1), "request is older than 7 days; ask the client to send a new one"},
		{"peer name", mustReq(t, "josh-laptop", strings.Repeat("D", 43)+"=", "", now), "a peer named 'josh-laptop' already exists"},
		{"peer key", mustReq(t, "fresh", keyA, "", now), "public key already registered to peer 'josh-laptop'"},
		{"peer name before key", mustReq(t, "bob-phone", keyA, "", now), "a peer named 'bob-phone' already exists"},
		{"pending name", mustReq(t, "newdev", strings.Repeat("D", 43)+"=", "", now), "a request named 'newdev' is already pending (`dmzctl vpn request deny newdev` to discard it)"},
		{"pending key", mustReq(t, "fresh", other, "", now), "same public key is already in pending request 'newdev'"},
	} {
		if _, _, err := StoreRequest(st, m, c.r, now); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	_ = keyB
	if _, warn, err := StoreRequest(st, m, mustReq(t, "w1", strings.Repeat("E", 43)+"=", "nosuch", now), now); err != nil ||
		warn != "warning: tunnel 'nosuch' is not in the config; choose one with approve --tunnel" {
		t.Errorf("warning: %q %v", warn, err)
	}
	// the boundary: exactly seven days is still valid
	if _, _, err := StoreRequest(st, m, mustReq(t, "edge", strings.Repeat("F", 43)+"=", "", now-RequestTTL), now); err != nil {
		t.Errorf("seven days exactly: %v", err)
	}
}

func TestLoadAndList_RENR7(t *testing.T) {
	st := newStore()
	st.files["good"] = MarshalStored(mustReq(t, "good", keyA, "wgr0", now-100))
	st.files["old"] = MarshalStored(mustReq(t, "old", keyS, "", now-RequestTTL-5))
	st.files["broken"] = []byte("{not json")
	st.files["nokey"] = []byte(`{"name":"nokey","created":1}`)
	st.files["Bad_Name"] = MarshalStored(mustReq(t, "good", keyA, "", now))
	for name, want := range map[string]string{
		"missing":  "no pending request 'missing' (see `dmzctl vpn request list`)",
		"old":      "request 'old' expired (older than 7 days); ask the client to send a new one",
		"broken":   "request 'broken' is corrupt: not valid JSON",
		"nokey":    "request 'nokey' is corrupt: 'public_key'",
		"Bad Name": "name: lowercase letters, digits and hyphens only (max 63)",
	} {
		if _, err := LoadRequest(st, name, now, false); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	if r, err := LoadRequest(st, "old", now, true); err != nil || r.Name != "old" {
		t.Errorf("deny loads an expired request: %+v %v", r, err)
	}
	l, err := ListRequests(st, now, true)
	if err != nil || len(l) != 1 || l[0].Name != "good" {
		t.Fatalf("list: %+v %v", l, err)
	}
	if !reflect.DeepEqual(st.log, []string{"rm old"}) {
		t.Errorf("expired requests are deleted on listing, corrupt ones are not: %v", st.log)
	}
	if _, ok := st.files["broken"]; !ok {
		t.Error("a corrupt file stays")
	}
	st.files["old"] = MarshalStored(mustReq(t, "old", keyS, "", now-RequestTTL-5))
	st.log = nil
	if _, _ = ListRequests(st, now, false); len(st.log) != 0 {
		t.Errorf("no purge: %v", st.log)
	}
}

func TestMarshalStored_RENR7(t *testing.T) {
	r, _ := NewRequest("a1", keyA, "wgr0", "café \"q\"", 7)
	want := "{\n \"v\": 1,\n \"name\": \"a1\",\n \"public_key\": \"" + keyA + "\",\n \"created\": 7,\n \"tunnel\": \"wgr0\",\n \"comment\": \"caf\\u00e9 \\\"q\\\"\"\n}\n"
	if got := string(MarshalStored(r)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	back, err := ParseStored([]byte(want))
	if err != nil || back != r {
		t.Errorf("roundtrip: %+v %v", back, err)
	}
}

func serverKeys(_ string) (string, string, error) {
	return " " + keyS + "\n", "/etc/dmz/wg/wgr0/public.key", nil
}

func TestApprove_RENR8(t *testing.T) {
	_, m := loadExample(t, "gateway-ha-vpn.yml")
	r := mustReq(t, "newdev", strings.Repeat("B", 43)+"=", "wgr0", now)
	a, err := Approve(m, r, ApproveOpts{}, serverKeys)
	if err != nil {
		t.Fatal(err)
	}
	if a.IP.String() != "10.99.0.4" || a.PrefixBits != 24 || a.Policy != nil || a.ServerKey != keyS || a.Tunnel.Name != "wgr0" {
		t.Errorf("approval: %+v", a)
	}
	p := a.Peer()
	if p.Name != "newdev" || p.IP.String() != "10.99.0.4" || p.PublicKey != r.PublicKey {
		t.Errorf("peer %+v", p)
	}
	resp, err := a.Response([]string{"10.99.0.0/24", "10.10.0.0/24"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Address != "10.99.0.4/24" || resp.Endpoint != "vpn.example.net:51820" || !reflect.DeepEqual(resp.DNS, []string{"10.10.0.254"}) ||
		resp.Keepalive != 25 || resp.ServerFingerprint != "C6DA-7B90-E9D9-100B" || resp.Tunnel != "wgr0" {
		t.Errorf("response %+v", resp)
	}

	t.Run("tunnel choice", func(t *testing.T) {
		for _, c := range []struct{ flag, reqT, want string }{
			{"", "", "the request names no tunnel; use --tunnel (wgr0, branch1)"},
			{"nosuch", "wgr0", "unknown tunnel 'nosuch'"},
			{"", "gone", "unknown tunnel 'gone'"},
			{"branch1", "wgr0", ""},
		} {
			_, err := ChooseTunnel(m, Request{Tunnel: c.reqT}, c.flag)
			if got := errText(err); got != c.want {
				t.Errorf("%+v: %q, want %q", c, got, c.want)
			}
		}
		_, one := loadExample(t, "gateway-vpn-policy.yml")
		if len(one.Tunnels()) == 1 {
			if tt, err := ChooseTunnel(one, Request{}, ""); err != nil || tt != one.Tunnels()[0] {
				t.Errorf("the only tunnel: %v %v", tt, err)
			}
		}
		_, none := loadExample(t, "gateway-standalone.yml")
		if _, err := ChooseTunnel(none, Request{}, ""); errText(err) != "the request names no tunnel; use --tunnel (none defined)" {
			t.Errorf("none: %v", err)
		}
	})
	t.Run("address", func(t *testing.T) {
		wgr0 := m.Tunnel("wgr0")
		for _, c := range []struct{ ip, want string }{
			{"auto", ""}, {"10.99.0.50", ""}, {"nope", "--ip: 'nope' is not an IPv4 address"}, {"fd00::1", "--ip: 'fd00::1' is not an IPv4 address"},
			{"10.98.0.5", "--ip: 10.98.0.5 is outside the tunnel subnet 10.99.0.0/24"}, {"10.99.0.2", "--ip: 10.99.0.2 is already in use"},
			{"10.99.0.1", "--ip: 10.99.0.1 is already in use"},
		} {
			ip, err := PickAddress(wgr0, c.ip)
			if got := errText(err); got != c.want {
				t.Errorf("%s: %q (%v), want %q", c.ip, got, ip, c.want)
			}
		}
	})
	t.Run("order of checks and messages", func(t *testing.T) {
		noEndpoint := mustReq(t, "x1", strings.Repeat("C", 43)+"=", "branch1", now)
		if _, err := Approve(m, noEndpoint, ApproveOpts{}, serverKeys); errText(err) != "tunnel subnet 172.31.1.0/30 is full" {
			t.Errorf("the address is allocated before the endpoint is checked: %v", err)
		}
		wgr0 := m.Tunnel("wgr0")
		saved := wgr0.Endpoint
		wgr0.Endpoint = nil
		if _, err := Approve(m, r, ApproveOpts{}, serverKeys); errText(err) != "tunnel 'wgr0' has no endpoint; set `endpoint: host:port` on it so clients know where to connect" {
			t.Errorf("%v", err)
		}
		wgr0.Endpoint = saved
		nokey := func(string) (string, string, error) { return "", "/etc/dmz/wg/wgr0/public.key", errors.New("enoent") }
		if _, err := Approve(m, r, ApproveOpts{}, nokey); errText(err) != "no server key at /etc/dmz/wg/wgr0/public.key; run `dmzctl apply` first (the role creates it)" {
			t.Errorf("%v", err)
		}
		if _, err := Approve(m, mustReq(t, "josh-laptop", strings.Repeat("C", 43)+"=", "wgr0", now), ApproveOpts{}, serverKeys); errText(err) != "a peer named 'josh-laptop' already exists" {
			t.Errorf("%v", err)
		}
		if _, err := Approve(m, r, ApproveOpts{IP: "10.99.0.2", Policy: "bogus"}, serverKeys); errText(err) != "--ip: 10.99.0.2 is already in use" {
			t.Errorf("address is checked before the policy: %v", err)
		}
		if _, err := Approve(m, r, ApproveOpts{Policy: "bogus"}, serverKeys); errText(err) != "--policy must be 'default:allow' or 'default:deny'" {
			t.Errorf("%v", err)
		}
	})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestPeerPolicy_RENR8(t *testing.T) {
	_, m := loadExample(t, "gateway-ha-vpn.yml")
	wgr0 := m.Tunnel("wgr0") // default deny, deny 10.10.0.5, permit lan tcp/22,443, egress_ip 203.0.113.6
	if p, err := PeerPolicy(wgr0, "", false); p != nil || err != nil {
		t.Errorf("neither flag: %v %v", p, err)
	}
	p, err := PeerPolicy(wgr0, "default:allow", false)
	if err != nil || p.Default != "allow" || len(p.Rules) != 2 || p.EgressIP != nil {
		t.Errorf("--policy: %+v %v", p, err)
	}
	if wgr0.Policy.Default != "deny" {
		t.Error("the tunnel policy must not change")
	}
	p, _ = PeerPolicy(wgr0, "", true)
	if len(p.Rules) != 3 || p.Rules[2].Kind != "internet" || p.Rules[2].Action != "permit" || p.EgressIP == nil || len(wgr0.Policy.Rules) != 2 {
		t.Errorf("--internet appends the rule and keeps egress_ip: %+v (tunnel rules %d)", p, len(wgr0.Policy.Rules))
	}
	// an existing permit internet rule is not doubled
	again, _ := PeerPolicy(&model.Tunnel{Policy: *p}, "", true)
	if len(again.Rules) != 3 {
		t.Errorf("doubled: %+v", again.Rules)
	}
	// egress_ip is dropped when no permit internet rule remains
	t2 := &model.Tunnel{Policy: model.Policy{Default: "deny", EgressIP: ptr(addr("203.0.113.6"))}}
	if p, _ := PeerPolicy(t2, "default:allow", false); p.EgressIP != nil {
		t.Errorf("egress kept: %+v", p)
	}
	if _, err := PeerPolicy(wgr0, "default:permit", false); errText(err) != "--policy must be 'default:allow' or 'default:deny'" {
		t.Errorf("%v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestPolicySummary_RENR8(t *testing.T) {
	_, m := loadExample(t, "gateway-ha-vpn.yml")
	got := PolicySummary(m, &m.Tunnel("wgr0").Policy)
	want := []string{"  default: deny", "  1. deny 10.10.0.5/32", "  2. permit lan tcp/22,443", "  internet: no"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
	bob := m.Tunnel("wgr0").Peers[1].Policy
	got = PolicySummary(m, bob)
	if got[len(got)-1] != "  INTERNET: yes, FULL routing; masqueraded to 203.0.113.3" {
		t.Errorf("%q", got)
	}
}
