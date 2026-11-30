// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// rqPlan renders a reference example, with extra top-level YAML appended, through parse, validate, resolve and Render.
func rqPlan(t *testing.T, example, extra string) *plan.Plan {
	t.Helper()
	return rqPlanEdit(t, example, func(s string) string { return s + extra })
}

// rqPlanEdit is rqPlan with the example text edited by f first.
func rqPlanEdit(t *testing.T, example string, f func(string) string) *plan.Plan {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", example+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse([]byte(f(string(b))))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("%s invalid: %v", example, errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

func rqFile(t *testing.T, p *plan.Plan, path string) string {
	t.Helper()
	f := p.File(path)
	if f == nil {
		t.Fatalf("no file %s in the plan", path)
	}
	return f.Content
}

// rqOrder requires every needle to occur in text, each after the previous one.
func rqOrder(t *testing.T, what, text string, needles ...string) {
	t.Helper()
	pos := 0
	for _, n := range needles {
		i := strings.Index(text[pos:], n)
		if i < 0 {
			t.Errorf("%s: %q missing or out of order", what, n)
			return
		}
		pos += i + len(n)
	}
}

// R-FW-1
func TestHold_RFW1_Files(t *testing.T) {
	p := rqPlan(t, "gateway-standalone", "")
	want := []struct {
		path, comp, validate string
		notify               []string
	}{
		{"/etc/dmz/nftables.hold", "hold", "/usr/bin/nft -c -f %s", nil},
		{"/etc/systemd/system/nftables.service.d/dmz.conf", "hold", "", []string{"daemon-reload"}},
		{"/etc/dmz/nftables.nft", "firewall", "/usr/bin/nft -c -f %s", []string{"reload nftables"}},
		{"/etc/nftables.conf", "firewall", "", []string{"reload nftables"}},
	}
	for _, w := range want {
		f := p.File(w.path)
		if f == nil {
			t.Errorf("%s not planned", w.path)
			continue
		}
		if f.Component != w.comp || f.Validate != w.validate || f.Mode != 0o644 || f.Owner != "root" || f.Group != "root" ||
			strings.Join(f.Notify, ",") != strings.Join(w.notify, ",") {
			t.Errorf("%s: %+v", w.path, f)
		}
	}
	if got := rqFile(t, p, "/etc/nftables.conf"); got != "#!/usr/bin/nft -f\n# dmzd: loads only its own table.\ninclude \"/etc/dmz/nftables.nft\"\n" {
		t.Errorf("nftables.conf: %q", got)
	}
	has := map[string]plan.Service{}
	for _, s := range p.Services {
		if s.Name == "nftables.service" {
			has[s.Component] = s
		}
	}
	for _, c := range []string{"hold", "firewall"} {
		if s, ok := has[c]; !ok || !s.Enabled || s.State != nil {
			t.Errorf("nftables.service in %s: %+v", c, s)
		}
	}
	pkg := false
	for _, x := range p.Packages {
		pkg = pkg || x == "nftables"
	}
	if !pkg {
		t.Error("package nftables not added")
	}
	owned := strings.Join(p.OwnedGlobs, " ")
	for _, o := range []string{"/etc/dmz/nftables.nft", "/etc/dmz/nftables.hold", "/etc/systemd/system/nftables.service.d/dmz.conf"} {
		if !strings.Contains(owned, o) {
			t.Errorf("%s not owned: %s", o, owned)
		}
	}
}

// R-FW-11
func TestMeters_RFW11(t *testing.T) {
	re := func(name, typ, timeout string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^    set ` + name + ` \{\n        type ` + typ + `\n        size 65535\n        flags dynamic,timeout\n        timeout ` + timeout + `\n    \}$`)
	}
	for _, tc := range []struct {
		example, name, typ, timeout string
	}{
		{"gateway-standalone", "icmp4_src", "ipv4_addr", "1m"},
		{"gateway-ipv6", "icmp6_src", "ipv6_addr", "1m"},
		{"gateway-ipv6-slaac", "ssh4_src", "ipv4_addr", "5m"},
		{"gateway-ipv6-slaac", "ssh6_src", "ipv6_addr", "5m"},
	} {
		nft := rqFile(t, rqPlan(t, tc.example, ""), "/etc/dmz/nftables.nft")
		if !re(tc.name, tc.typ, tc.timeout).MatchString(nft) {
			t.Errorf("%s: meter %s wrong or missing", tc.example, tc.name)
		}
	}
}

// R-FW-14
func TestCounters_RFW14_OffStripsAllButDropLog(t *testing.T) {
	on := rqFile(t, rqPlan(t, "gateway-ha-vpn", ""), "/etc/dmz/nftables.nft")
	off := rqFile(t, rqPlan(t, "gateway-ha-vpn", "\nperformance:\n  rule_counters: false\n"), "/etc/dmz/nftables.nft")
	if !strings.Contains(on, "counter jump drop_log") || !strings.Contains(on, "counter snat") {
		t.Fatal("default render lacks counters")
	}
	chain := ""
	for _, l := range strings.Split(off, "\n") {
		if m := regexp.MustCompile(`^    chain (\S+) \{`).FindStringSubmatch(l); m != nil {
			chain = m[1]
		}
		body := l
		if i := strings.Index(l, " comment \""); i >= 0 {
			body = l[:i]
		}
		switch {
		case chain == "drop_log", chain == "output":
		case regexp.MustCompile(`^    counter \w+ \{$`).MatchString(body): // a named counter's declaration
		case regexp.MustCompile(`(^|[^\w-])counter\s`).MatchString(regexp.MustCompile(`counter name \S+`).ReplaceAllString(body, "")):
			// an anonymous counter is stripped; `counter name x` (a named one, R-FW-14, R-DHCP-15) always counts
			t.Errorf("chain %s keeps a counter: %s", chain, l)
		}
	}
	if !strings.Contains(off, "        counter drop\n") {
		t.Error("drop_log counter was stripped")
	}
}

// R-FW-34
func TestDropLog_RFW34(t *testing.T) {
	for _, tc := range []struct{ extra, first string }{
		{"", `limit rate 100/second log prefix "dmz-drop: " group 1 comment "copy to netlink monitor (nflog)"`},
		{"\nmonitor:\n  nflog_rate: 0\n  nflog_group: 7\n", `log prefix "dmz-drop: " group 7 comment "copy to netlink monitor (nflog)"`},
		{"\nmonitor:\n  nflog_rate: 25\n  nflog_group: 7\n", `limit rate 25/second log prefix "dmz-drop: " group 7 comment "copy to netlink monitor (nflog)"`},
	} {
		nft := rqFile(t, rqPlan(t, "gateway-standalone", tc.extra), "/etc/dmz/nftables.nft")
		rqOrder(t, "drop_log", nft, "    chain drop_log {\n        "+tc.first+"\n",
			`        limit rate 10/second log prefix "dmz-drop: " comment "kernel log, rate limited, for dmzctl"`+"\n", "        counter drop\n    }")
		if !strings.Contains(nft, "        jump drop_log\n") {
			t.Error("no default drop jumps to drop_log")
		}
	}
}

// R-FW-35
func TestFlowtable_RFW35(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-multi-lan", "\nperformance:\n  flowtable: true\n"), "/etc/dmz/nftables.nft")
	if !strings.Contains(nft, "    flowtable ft {\n        hook ingress priority 0\n        devices = { \"wan0\", \"v20\", \"v30\" }\n    }\n") {
		t.Errorf("flowtable block wrong:\n%s", nft)
	}
	if off := rqFile(t, rqPlan(t, "gateway-multi-lan", ""), "/etc/dmz/nftables.nft"); strings.Contains(off, "flowtable") {
		t.Error("flowtable by default")
	}
}

// R-FW-17
func TestInput_RFW17_Order(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-ipv6", ""), "/etc/dmz/nftables.nft")
	in := nft[strings.Index(nft, "    chain input {"):]
	in = in[:strings.Index(in, "\n    }")]
	rqOrder(t, "input", in,
		"iif \"lo\" accept\n", "ct state invalid drop\n",
		"meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } add @icmp4_src { ip saddr limit rate over 10/second burst 10 packets } counter drop comment \"ICMP flood limit per source (established ICMP flows included)\"\n",
		"meta l4proto ipv6-icmp icmpv6 type echo-request add @icmp6_src { ip6 saddr limit rate over 10/second burst 10 packets } counter drop comment \"echo-request flood limit per source (IPv6)\"\n",
		"ct state established,related accept\n",
		"icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept comment \"icmpv6: neighbour discovery and errors\"\n",
		"meta pkttype { broadcast, multicast } drop\n", "jump drop_log")
	v4 := rqFile(t, rqPlan(t, "gateway-standalone", ""), "/etc/dmz/nftables.nft")
	if strings.Contains(v4, "icmp6_src {") && strings.Contains(v4, "nd-router") {
		t.Error("IPv6 rules without ipv6_on")
	}
}

// R-FW-18
func TestServices_RFW18(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-ipv6-slaac", ""), "/etc/dmz/nftables.nft")
	for _, w := range []string{
		`tcp dport 22 accept comment "lan office ssh"`, `udp dport 67 accept comment "lan office dhcp server"`,
		`comment "lan office icmpv6 echo"`,
		`tcp dport 22 ct state new add @ssh4_src { ip saddr limit rate over 10/minute burst 5 packets } counter drop`,
	} {
		if !strings.Contains(nft, w) {
			t.Errorf("missing %q", w)
		}
	}
	// ssh is metered outside only, never on the LAN
	for _, l := range strings.Split(nft, "\n") {
		if strings.Contains(l, "@ssh4_src") && !strings.Contains(l, `"wan`) {
			t.Errorf("metered ssh not on the WAN: %s", l)
		}
	}
	// the service lists keep the configured order: lan ssh, dhcp, dns, icmp
	std := rqFile(t, rqPlan(t, "gateway-standalone", ""), "/etc/dmz/nftables.nft")
	if !strings.Contains(std, `iifname "lan0" meta l4proto { tcp, udp } th dport 53 accept comment "lan dns"`) {
		t.Error("dns service rule missing")
	}
	rqOrder(t, "lan services", nft, `comment "lan office ssh"`, `comment "lan office dhcp server"`, `comment "lan office icmp"`)
}

// R-FW-19; R-SEC-8 and report-56: every pair with a sync key runs the guard (Q-HA-18, R-HA-33), so its sync channel is open from the peer in a VIP pair too
// (rig run 793: hostb dropped hosta's guard frames on tcp 7307 and the standby's guard waited 10 s for the primary on every start).
func TestHA_RFW19_PeerRules(t *testing.T) {
	for _, tc := range []struct {
		example string
		sync    bool
	}{{"gateway-ha-vpn", true}, {"gateway-ha-6in4", true}, {"gateway-ha-shared-wan", true}} {
		nft := rqFile(t, rqPlan(t, tc.example, ""), "/etc/dmz/nftables.nft")
		h := regexp.MustCompile(`iifname "(\w+)" ip saddr (\S+) `).FindStringSubmatch(nft[strings.Index(nft, "HA peer")-200:])
		if h == nil {
			t.Fatalf("%s: no HA peer rule", tc.example)
		}
		pre := `iifname "` + h[1] + `" ip saddr ` + h[2] + " "
		order := []string{pre + `ip protocol vrrp accept comment "HA peer: vrrp"`, pre + `udp dport 3780 accept comment "HA peer: conntrackd state sync"`,
			pre + `tcp dport { 22, 8000 } accept comment "HA peer: ssh, kea ha api"`}
		if tc.sync {
			order = append(order, `accept comment "HA peer: guard sync channel"`)
		}
		order = append(order, pre+`meta l4proto icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept comment "HA peer: ping"`)
		rqOrder(t, tc.example, nft, order...)
		if n := strings.Count(nft, `iifname "`+h[1]+`" ip saddr `+h[2]); n != len(order) {
			t.Errorf("%s: %d rules from the HA link, want %d", tc.example, n, len(order))
		}
	}
}

// R-FW-20
func TestTunnel6_RFW20(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-6in4", ""), "/etc/dmz/nftables.nft")
	rqOrder(t, "6in4", nft,
		`iifname "wan0" ip saddr 216.66.22.2 meta l4proto 41 accept comment "6in4 from the broker 216.66.22.2"`,
		`iifname "wan0" ip saddr 216.66.22.2 meta l4proto icmp icmp type echo-request limit rate 5/second accept comment "tunnel broker reachability ping"`)
	if !strings.Contains(nft, "he-wan0") {
		t.Error("the tunnel device does not appear in the ruleset")
	}
}

// R-FW-22 and R-FW-29, R-FW-32
func TestVPN_RFW22_29_32(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-ha-vpn", ""), "/etc/dmz/nftables.nft")
	rqOrder(t, "vpn input", nft,
		`iifname "vh-remote" ip saddr @src_wgr0 meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept comment "vpn wgr0 icmp"`,
		`iifname "vh-remote" ip saddr @src_wgr0 meta l4proto { tcp, udp } th dport 53 accept comment "vpn wgr0 dns"`,
		`iifname "vh-s2s" ip saddr @src_branch1 meta l4proto icmp`,
		`iifname "vh-s2s" ip saddr 172.31.1.2 ip daddr 10.98.255.1 tcp dport 179 accept comment "bgp branch1"`)
	if strings.Contains(nft, `"vh-remote" ip saddr @src_wgr0 tcp dport 22`) {
		t.Error("a VPN peer reaches ssh")
	}
	// R-FW-29: a peer policy replaces the tunnel's; steps in order, ending in the default
	rqOrder(t, "policy", nft, "    chain pol_wgr0 {", `comment "wgr0: deny 10.10.0.5/32"`, `comment "wgr0: default deny"`)
	for _, c := range []string{"pol_wgr0__bob_phone", "pol_branch1", "inb_wgr0", "inb_branch1"} {
		if !strings.Contains(nft, "    chain "+c+" {") {
			t.Errorf("chain %s missing", c)
		}
	}
	if !strings.Contains(nft, `comment "inbound branch1: default deny"`) {
		t.Error("inbound default deny step missing (default inbound is deny)")
	}
	// R-FW-32: hand over to the destination tunnel's inbound chain, a peer unit before the tunnel unit
	rqOrder(t, "hand-over", nft,
		`oifname "vh-remote" ip daddr { 10.99.0.3/32 } jump inb_wgr0__bob_phone`, `oifname "vh-remote" ip daddr @src_wgr0 jump inb_wgr0`)
	rqOrder(t, "forward order", nft, `jump pol_wgr0__bob_phone`, `jump pol_wgr0 `, `jump pol_branch1 `)
}

// R-FW-24
func TestZones_RFW24(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-multi-lan", ""), "/etc/dmz/nftables.nft")
	for _, w := range []string{
		`iifname "v20" oifname "v30" accept comment "zone office -> guest: allow"`,
		`iifname "v30" oifname "v20" counter jump drop_log comment "zone guest -> office: deny"`,
	} {
		if !strings.Contains(nft, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(nft, `iifname "v20" oifname "v30" counter`) {
		t.Error("an allow rule renders as deny")
	}
}

// R-FW-28
func TestForward_RFW28_NoOtherWanToLan(t *testing.T) {
	for _, ex := range []string{"gateway-standalone", "gateway-ha-shared-wan", "gateway-multi-lan", "gateway-bond-bridge"} {
		nft := rqFile(t, rqPlan(t, ex, ""), "/etc/dmz/nftables.nft")
		fw := nft[strings.Index(nft, "    chain forward {"):]
		fw = fw[:strings.Index(fw, "\n    }")]
		for _, l := range strings.Split(fw, "\n") {
			l = strings.TrimSpace(l)
			if !strings.HasPrefix(l, "iifname \"wan") || !strings.Contains(l, "oifname") {
				continue
			}
			// the only wan -> lan paths: ct status dnat (port forward) and the established return flow
			if !strings.Contains(l, "ct status dnat") && !strings.Contains(l, "ct state") && !strings.Contains(l, "ip daddr") {
				t.Errorf("%s: unexpected wan -> lan forward: %s", ex, l)
			}
			if strings.Contains(l, "wan0p") {
				t.Errorf("%s: the underlay forwards: %s", ex, l)
			}
		}
	}
}

// R-FW-33
func TestOutput_RFW33(t *testing.T) {
	std := rqFile(t, rqPlan(t, "gateway-standalone", ""), "/etc/dmz/nftables.nft")
	if !strings.Contains(std, "    chain output {\n        type filter hook output priority filter; policy accept;\n    }\n") {
		t.Error("output is not empty without shared WAN")
	}
	nft := rqFile(t, rqPlan(t, "gateway-ha-shared-wan", ""), "/etc/dmz/nftables.nft")
	rqOrder(t, "output", nft, "    chain output {",
		`oifname { "wan0", "wan0p" } ip protocol vrrp counter name ha_leak drop`,
		`oifname { "wan0", "wan0p" } udp dport 3780 counter name ha_leak drop`,
		`oifname { "wan0", "wan0p" } tcp dport 7307 counter name ha_leak drop`,
		`oifname { "wan0", "wan0p" } ip daddr 224.0.0.0/4 counter name wan_mcast drop`)
}

// R-FW-13
func TestComment_RFW13_QuotedAndClipped(t *testing.T) {
	long := strings.Repeat("x", 200)
	multi := strings.Repeat("a", 124) + "é" + strings.Repeat("b", 20) // the é straddles byte 125
	for _, tc := range []struct{ in, want string }{
		{`say "hi"`, `say 'hi'`},
		{strings.Repeat("a", 128), strings.Repeat("a", 128)},
		{long, strings.Repeat("x", 125) + "..."},
		{multi, strings.Repeat("a", 124) + "..."},
		{`"` + long, `'` + strings.Repeat("x", 124) + "..."},
	} {
		c := newChain("t", "", true)
		c.add("accept", tc.in)
		want := `accept comment "` + tc.want + `"`
		if len(c.rules) != 1 || c.rules[0] != want {
			t.Errorf("%.20q: got %q", tc.in, c.rules)
		}
		if n := len(tc.want); n > 128 {
			t.Errorf("clipped comment is %d bytes", n)
		}
	}
	if c := newChain("t", "", true); func() bool { c.add("accept"); return c.rules[0] != "accept" }() {
		t.Error("a rule without comment got one")
	}
}

// TestVPNPermitCidr_RVPN26_Case1: a `permit <cidr>` whose destination is a peer network of another tunnel goes through that tunnel's inbound
// chain (Q-FW-7, R-VPN-26 case 1); a destination outside every peer network is still accepted directly.
func TestVPNPermitCidr_RVPN26_Case1(t *testing.T) {
	p := rqPlanEdit(t, "gateway-vpn-policy", func(s string) string {
		return strings.Replace(s, "to: 10.20.0.0/24, proto: icmp}", "to: 192.168.60.0/24, proto: icmp}", 1)
	})
	nft := rqFile(t, p, "/etc/dmz/nftables.nft")
	ch := nft[strings.Index(nft, "chain pol_roam {"):]
	ch = ch[:strings.Index(ch, "\n    }")]
	want := "ip daddr { 172.31.2.2/32, 192.168.60.0/24 } ip daddr 192.168.60.0/24 meta l4proto icmp jump inb_sites__site1"
	if !strings.Contains(ch, want) {
		t.Errorf("no inbound hand-off for the permit cidr in pol_roam:\n%s", ch)
	}
	if !strings.Contains(ch, "ip daddr 192.168.60.0/24 meta l4proto icmp accept") {
		t.Errorf("no direct accept for the rest of the cidr:\n%s", ch)
	}
}
