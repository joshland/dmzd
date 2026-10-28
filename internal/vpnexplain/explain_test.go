// SPDX-License-Identifier: GPL-2.0-only

package vpnexplain

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func load(t testing.TB, name string) *model.Model {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func loadYAML(t testing.TB, text string) *model.Model {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func explain(t *testing.T, m *model.Model, who, to, proto string, port int64, from string) Result {
	t.Helper()
	src, err := FindSource(m, who)
	if err != nil {
		t.Fatal(err)
	}
	q := Query{To: netip.MustParseAddr(to), Proto: proto, Port: port}
	if from != "" {
		q.From = netip.MustParseAddr(from)
	}
	r, err := Explain(m, src, q)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ptr[T any](v T) *T { return &v }

func TestExplainFormat_RVPN22(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	for _, c := range []struct {
		who, to string
		port    int64
		code    int
		want    string
	}{
		{"bob-phone", "8.8.8.8", 443, 0, "bob-phone -> 8.8.8.8 tcp/443\n" +
			"  peer policy, step 1: permit internet\n" +
			"  => ALLOW   (destination class: internet)\n" +
			"  NAT: snat -> 203.0.113.3\n" +
			"  path: wgr0 -> netns remote -> vh-remote -> main -> wan0 (NAT)\n"},
		{"josh-laptop", "8.8.8.8", 443, 3, "josh-laptop -> 8.8.8.8 tcp/443\n" +
			"  tunnel policy, step 3: default deny\n" +
			"  => DENY   (destination class: internet)\n" +
			"  path: wgr0 -> netns remote -> vh-remote -> main (dropped, logged)\n"},
		{"josh-laptop", "10.10.0.5", 22, 3, "josh-laptop -> 10.10.0.5 tcp/22\n" +
			"  tunnel policy, step 1: deny 10.10.0.5/32\n" +
			"  => DENY   (destination class: lan)\n" +
			"  path: wgr0 -> netns remote -> vh-remote -> main (dropped, logged)\n"},
		{"josh-laptop", "10.10.1.50", 443, 0, "josh-laptop -> 10.10.1.50 tcp/443\n" +
			"  tunnel policy, step 2: permit lan tcp/22,443\n" +
			"  => ALLOW   (destination class: lan)\n" +
			"  path: wgr0 -> netns remote -> vh-remote -> main -> lan0\n"},
		{"josh-laptop", "10.99.0.3", 22, 3, "josh-laptop -> 10.99.0.3 tcp/22\n" +
			"  destination is on the same tunnel: dropped inside the namespace (client_isolation: true)\n" +
			"  => DENY   (destination class: tunnel:wgr0)\n" +
			"  path: wgr0 -> netns remote (dropped)\n"},
	} {
		r := explain(t, m, c.who, c.to, "tcp", c.port, "")
		if got := r.Format(); got != c.want || r.ExitCode() != c.code {
			t.Errorf("%s -> %s\n got  %q (exit %d)\n want %q (exit %d)", c.who, c.to, got, r.ExitCode(), c.want, c.code)
		}
	}
	// the tunnel-level form, no port, other protocols
	r := explain(t, m, "wgr0", "10.10.0.6", "udp", 0, "")
	if want := "tunnel wgr0 -> 10.10.0.6 udp\n  tunnel policy, step 3: default deny\n  => DENY   (destination class: lan)\n" +
		"  path: wgr0 -> netns remote -> vh-remote -> main (dropped, logged)\n"; r.Format() != want {
		t.Errorf("%q", r.Format())
	}
}

func TestFindSource_RVPN22(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	if s, err := FindSource(m, "bob-phone"); err != nil || s.Peer == nil || s.Tunnel.Name != "wgr0" {
		t.Errorf("%+v %v", s, err)
	}
	if s, err := FindSource(m, "branch1"); err != nil || s.Peer == nil {
		t.Errorf("a peer wins over a tunnel of the same name: %+v %v", s, err)
	}
	if s, err := FindSource(m, "wgr0"); err != nil || s.Peer != nil || s.Who() != "tunnel wgr0" {
		t.Errorf("%+v %v", s, err)
	}
	if _, err := FindSource(m, "nobody"); err == nil || err.Error() != "no peer or tunnel named 'nobody'" {
		t.Errorf("%v", err)
	}
	m.Tunnel("branch1").Peers[0].Name = "josh-laptop"
	if _, err := FindSource(m, "josh-laptop"); err == nil || err.Error() != "'josh-laptop' is ambiguous: wgr0, branch1" {
		t.Errorf("%v", err)
	}
}

func TestEvaluateCases_RVPN18to20(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	wgr0, branch := m.Tunnel("wgr0"), m.Tunnel("branch1")
	josh := wgr0.Peers[0]
	ev := func(dst string, port int64) Result {
		r, err := Explain(m, Source{wgr0, josh}, Query{To: netip.MustParseAddr(dst), Proto: "tcp", Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if ev("10.10.0.5", 22).Decision.Allowed || !ev("10.10.0.6", 22).Decision.Allowed || ev("10.10.0.6", 8080).Decision.Allowed {
		t.Error("first match wins")
	}
	if !ev("10.10.1.50", 443).Decision.Allowed {
		t.Error("a secondary LAN counts as lan")
	}
	// default allow is internal only; the other tunnel's inbound policy has its say (SR-013)
	josh.Policy = &model.Policy{Default: "allow", InboundDefault: "deny"}
	if !ev("10.10.0.5", 1234).Decision.Allowed || ev("8.8.8.8", 53).Decision.Allowed {
		t.Error("default allow: internal only")
	}
	d := ev("192.168.50.7", 22).Decision
	if d.Allowed || !strings.Contains(d.Notes[len(d.Notes)-1], "inbound policy of tunnel branch1") {
		t.Errorf("%+v", d)
	}
	branch.Policy.InboundDefault = "allow"
	if !ev("192.168.50.7", 22).Decision.Allowed {
		t.Error("inbound default allow")
	}
	branch.Policy.InboundDefault = "deny"
	branch.Policy.InboundRules = append([]model.Rule{{Action: "permit", Kind: "tunnel", Value: "wgr0", Proto: ptr("tcp"), Ports: [][2]int64{{22, 22}}}}, branch.Policy.InboundRules...)
	if !ev("192.168.50.7", 22).Decision.Allowed || ev("192.168.50.7", 23).Decision.Allowed {
		t.Error("inbound rule from the source tunnel, port carried over")
	}
	// an isolated destination tunnel is unreachable under default allow
	branch.Isolated = true
	if ev("192.168.50.7", 22).Decision.Allowed {
		t.Error("isolated")
	}
	branch.Isolated = false
	// icmp matches only a rule without ports
	josh.Policy = &model.Policy{Default: "deny", Rules: []model.Rule{{Action: "permit", Kind: "lan", Proto: ptr("icmp")}}}
	r, _ := Explain(m, Source{wgr0, josh}, Query{To: netip.MustParseAddr("10.10.0.5"), Proto: "icmp"})
	r2, _ := Explain(m, Source{wgr0, josh}, Query{To: netip.MustParseAddr("10.10.0.5"), Proto: "tcp", Port: 22})
	if !r.Decision.Allowed || r2.Decision.Allowed {
		t.Error("icmp proto matching")
	}
}

func TestPrivateIsNotInternet_RVPN19(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	wgr0 := m.Tunnel("wgr0")
	bob := wgr0.Peers[1]
	ev := func() Result {
		r, _ := Explain(m, Source{wgr0, bob}, Query{To: netip.MustParseAddr("172.20.0.1"), Proto: "tcp", Port: 80})
		return r
	}
	if d := ev().Decision; d.DstClass != "internet" || d.Allowed {
		t.Errorf("%+v", d)
	}
	bob.Policy.InternetAllowPrivate = true
	if !ev().Decision.Allowed {
		t.Error("internet_allow_private")
	}
}

const base = `
hostname: fw
wan: {match: {mac: "aa:bb:cc:dd:ee:01"}, name: wan0, address: 203.0.113.2/29, gateway: 203.0.113.1, dns: [9.9.9.9]}
lan: {match: {mac: "aa:bb:cc:dd:ee:02"}, name: lan0, address: 10.20.0.1/24, dhcp: {enabled: false}}
vpn:
  shared:
    transit: 10.99.255.0/30
    tunnels:
      - name: ta
        listen_port: 51820
        address: 10.99.0.1/24
        client_isolation: false
        policy: %s
        peers:
          - {name: a1, ip: 10.99.0.2, public_key: "iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="}
      - name: tb
        listen_port: 51821
        address: 10.99.1.1/24
        policy: %s
        peers:
          - {name: b1, ip: 10.99.1.2, public_key: "NCb7xAYQ1JFrsiYD91TkIfcgLkYesYYrBIoMBg8h+Bs="}
  other:
    transit: 10.99.255.4/30
    tunnels:
      - name: tc
        listen_port: 51822
        address: 10.98.0.1/24
        policy: %s
        peers:
          - {name: c1, ip: 10.98.0.2, public_key: "+QaGoZrRW1Vvfp45Aejx6bVGxr040UOwzrwnGCTgcAE="}
          - name: c2
            ip: 10.98.0.3
            public_key: "o1dZZCwxKRpaziAbbLT4725HKRrJnFia/1Y9E1ZpL9E="
            policy: %s
          - name: site
            ip: 10.98.0.4
            public_key: "K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA="
            remote_prefixes: [192.168.60.0/24, 192.168.61.0/24]
`

func cfg(a, b, c, c2 string) string {
	return sprintf(base, a, b, c, c2)
}

func sprintf(f string, a ...string) string {
	for _, s := range a {
		f = strings.Replace(f, "%s", s, 1)
	}
	return f
}

const (
	denyAll   = "{default: deny}"
	allowAll  = "{default: allow}"
	inAllow   = "{default: allow, inbound: {default: allow}}"
	permitTb  = "{default: deny, rules: [{action: permit, to: tb}]}"
	permitNet = "{default: deny, rules: [{action: permit, to: 10.99.1.0/24}]}"
)

// R-VPN-26 case 1 (Q-FW-4): a `permit <cidr>` into another tunnel goes through that tunnel's inbound policy.
func TestQFW4_CidrIntoTunnelUsesInbound(t *testing.T) {
	cidr := "{default: deny, rules: [{action: permit, to: 10.99.1.0/24}]}"
	// c1 (namespace other) -> b1 (tb, namespace shared): the cidr rule hands the packet to tb's inbound chain, which denies
	m := loadYAML(t, cfg(denyAll, denyAll, cidr, denyAll))
	r := explain(t, m, "c1", "10.99.1.2", "tcp", 22, "")
	if r.Decision.Allowed || len(r.Decision.Notes) != 2 || r.Decision.Notes[0] != "tunnel policy, step 1: permit 10.99.1.0/24" ||
		r.Decision.Notes[1] != "inbound policy of tunnel tb, step 1: default deny" {
		t.Errorf("%s", r.Format())
	}
	// with the inbound policy open it passes, and the path goes through tb's namespace veth
	m = loadYAML(t, cfg(denyAll, "{default: deny, inbound: {default: allow}}", cidr, denyAll))
	r = explain(t, m, "c1", "10.99.1.2", "tcp", 22, "")
	if !r.Decision.Allowed || r.Decision.Path != "tc -> netns other -> vh-other -> main -> vh-shared -> tb" {
		t.Errorf("%s", r.Format())
	}
	// a cidr into an address that is no peer of any tunnel is accepted directly, as before
	r = explain(t, m, "c1", "10.99.1.200", "tcp", 22, "")
	if !r.Decision.Allowed || len(r.Decision.Notes) != 1 {
		t.Errorf("%s", r.Format())
	}
}

// Two tunnels of one namespace are not forwarded to each other inside it (R-VPN-8, Q-FW-4).
func TestQFW4_SharedNamespaceDrop(t *testing.T) {
	m := loadYAML(t, cfg(permitTb, "{default: deny, inbound: {default: allow}}", denyAll, denyAll))
	r := explain(t, m, "a1", "10.99.1.2", "tcp", 22, "")
	want := "a1 -> 10.99.1.2 tcp/22\n" +
		"  destination is on tunnel tb, which shares netns shared: tunnels of one namespace are not forwarded to each other (dropped inside the namespace)\n" +
		"  => DENY   (destination class: tunnel:tb)\n  path: ta -> netns shared (dropped)\n"
	if r.Format() != want || r.ExitCode() != 3 {
		t.Errorf("%s", r.Format())
	}
}

// R-VPN-26 case 2: the gateway address of another tunnel (in its subnet, no peer) does not match `default allow` or `permit <tunnel>`.
func TestQFW4_TunnelSubnetNotPeer(t *testing.T) {
	m := loadYAML(t, cfg(denyAll, denyAll, allowAll, denyAll))
	// tc -> ta: default allow hands peers' addresses to ta's inbound chain (default deny) ...
	r := explain(t, m, "c1", "10.99.0.2", "tcp", 22, "")
	if r.Decision.Allowed || r.Decision.Notes[0] != "tunnel policy, step 1: default allow (internal destinations only)" || len(r.Decision.Notes) != 2 {
		t.Errorf("%s", r.Format())
	}
	// ... but ta's own address is no peer network: nothing matches, default deny
	r = explain(t, m, "c1", "10.99.0.1", "tcp", 22, "")
	if r.Decision.Allowed || len(r.Decision.Notes) != 1 || r.Decision.Notes[0] != "tunnel policy, step 2: default deny" {
		t.Errorf("%s", r.Format())
	}
	if r.Decision.DstClass != "tunnel:ta" {
		t.Errorf("class %s", r.Decision.DstClass)
	}
	// the same for `permit <tunnel>`
	m = loadYAML(t, cfg(denyAll, denyAll, "{default: deny, rules: [{action: permit, to: ta}]}", denyAll))
	r = explain(t, m, "c1", "10.99.0.1", "tcp", 22, "")
	if r.Decision.Allowed || r.Decision.Notes[0] != "tunnel policy, step 2: default deny" {
		t.Errorf("%s", r.Format())
	}
}

// R-VPN-26 case 3: inbound `from: <cidr>` matches the packet's source address (explain --from).
func TestQFW4_FromAddress(t *testing.T) {
	inb := "{default: deny, inbound: {default: deny, rules: [{action: permit, from: 192.168.60.0/25}]}}"
	m := loadYAML(t, cfg(inb, denyAll, "{default: deny, rules: [{action: permit, to: ta}]}", denyAll))
	// the site peer holds 192.168.60.0/24 and 192.168.61.0/24; its policy is the tunnel's, which permits ta
	c1 := explain(t, m, "tc", "10.99.0.2", "tcp", 22, "")
	if !c1.Decision.Allowed { // no address given: the CIDR overlaps the tunnel's networks (the formula's reading)
		t.Errorf("tunnel-level query without --from: %s", c1.Format())
	}
	if r := explain(t, m, "tc", "10.99.0.2", "tcp", 22, "192.168.60.7"); !r.Decision.Allowed {
		t.Errorf("an address in the CIDR: %s", r.Format())
	}
	if r := explain(t, m, "tc", "10.99.0.2", "tcp", 22, "192.168.60.200"); r.Decision.Allowed {
		t.Errorf("an address outside the CIDR: %s", r.Format())
	}
	if r := explain(t, m, "tc", "10.99.0.2", "tcp", 22, "192.168.61.1"); r.Decision.Allowed {
		t.Errorf("another prefix of the same site: %s", r.Format())
	}
	// a client peer's own address is the source by default
	if r := explain(t, m, "c1", "10.99.0.2", "tcp", 22, ""); r.Decision.Allowed {
		t.Errorf("c1 is not in the CIDR: %s", r.Format())
	}
	src, _ := FindSource(m, "c1")
	if _, err := Explain(m, src, Query{To: netip.MustParseAddr("10.99.0.2"), From: netip.MustParseAddr("1.2.3.4")}); err == nil ||
		err.Error() != "--from: 1.2.3.4 is not a source address of c1" {
		t.Errorf("%v", err)
	}
}

// R-VPN-21: only a unit with a `permit internet` rule is NATed; a `permit <cidr>` to a public address is forwarded as it is.
func TestNATOnlyWithInternetRule_RVPN21(t *testing.T) {
	m := loadYAML(t, cfg(denyAll, denyAll, "{default: deny, rules: [{action: permit, to: 8.8.8.0/24}]}", denyAll))
	r := explain(t, m, "c1", "8.8.8.8", "tcp", 53, "")
	if !r.Decision.Allowed || r.Decision.NAT != "" || strings.Contains(r.Decision.Path, "NAT") {
		t.Errorf("%s", r.Format())
	}
	m = loadYAML(t, cfg(denyAll, denyAll, "{default: deny, rules: [{action: permit, to: internet}]}", denyAll))
	r = explain(t, m, "c1", "8.8.8.8", "tcp", 53, "")
	if r.Decision.NAT != "masquerade -> WAN address" || !strings.HasSuffix(r.Decision.Path, "wan0 (NAT)") {
		t.Errorf("%s", r.Format())
	}
}
