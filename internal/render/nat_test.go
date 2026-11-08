// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// natModel is the standalone example (schema v2) with the given firewall lines in place of its port forward line, a snat
// list inserted before port_forwards, and a routes section appended.
func natModel(t *testing.T, pf, snat, routes string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if pf != "" {
		s = strings.Replace(s, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n", pf, 1)
	}
	if snat != "" {
		s = strings.Replace(s, "  port_forwards:\n", "  snat:\n"+snat+"  port_forwards:\n", 1)
	}
	s += "\nschema_version: 2\n"
	if routes != "" {
		s += "routes:\n" + routes
	}
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// chainText is the text of one nft chain (from its header to its closing brace).
func chainText(t *testing.T, nft, header string) string {
	t.Helper()
	i := strings.Index(nft, header)
	if i < 0 {
		t.Fatalf("no chain %q", header)
	}
	j := strings.Index(nft[i:], "\n    }")
	return nft[i : i+j]
}

// TestNAT_RNAT1_FromRules: a port forward with from renders its ip saddr set in the dnat rule and in the forward accept rule.
func TestNAT_RNAT1_FromRules(t *testing.T) {
	m := natModel(t, "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, from: [203.0.113.10/32, 198.51.100.0/24]}\n", "", "")
	nft := nft(m)
	for _, want := range []string{
		`iifname "wan0" ip daddr { 203.0.113.2 } ip saddr { 203.0.113.10/32, 198.51.100.0/24 } tcp dport 443 counter dnat ip to 10.10.0.10:443`,
		`iifname "wan0" oifname "lan0" ip saddr { 203.0.113.10/32, 198.51.100.0/24 } ip daddr 10.10.0.10 tcp dport 443 ct status dnat counter accept`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("the ruleset lacks\n  %s\nin\n%s", want, nft)
		}
	}
}

// TestNAT_RNAT1_NoFromIsUnchanged: a forward without from keeps its rules, with no saddr match.
func TestNAT_RNAT1_NoFromIsUnchanged(t *testing.T) {
	nft := nft(natModel(t, "", "", ""))
	if strings.Contains(chainText(t, nft, "chain prerouting {"), "saddr") {
		t.Error("a source match in the dnat rule without from")
	}
	for _, want := range []string{`iifname "wan0" ip daddr { 203.0.113.2 } tcp dport 443 counter dnat ip to 10.10.0.10:443`, `iifname "wan0" oifname "lan0" ip daddr 10.10.0.10 tcp dport 443 ct status dnat counter accept`} {
		if !strings.Contains(nft, want) {
			t.Errorf("the ruleset lacks %q", want)
		}
	}
}

// TestNAT_RNAT2_SnatRules: snat with to matches the destination after the source; the first match is the first rule in the chain.
func TestNAT_RNAT2_SnatRules(t *testing.T) {
	snat := "    - {from: 10.10.0.20, to: 198.51.100.0/24, wan_ip: 203.0.113.2}\n    - {from: 10.10.0.0/24, wan_ip: 203.0.113.2}\n"
	nft := nft(natModel(t, "", snat, ""))
	post := chainText(t, nft, "chain postrouting {")
	first := `oifname "wan0" ip saddr 10.10.0.20/32 ip daddr 198.51.100.0/24 counter snat ip to 203.0.113.2`
	second := `oifname "wan0" ip saddr 10.10.0.0/24 counter snat ip to 203.0.113.2`
	i, j := strings.Index(post, first), strings.Index(post, second)
	if i < 0 || j < 0 {
		t.Fatalf("missing snat rules in\n%s", post)
	}
	if i > j {
		t.Errorf("the destination-matched rule must come first, in\n%s", post)
	}
}

// TestNAT_RNAT3_StaticPortRules: static_ports keeps the source port of the listed tcp/udp ports (no random flag), before the general masquerade.
func TestNAT_RNAT3_StaticPortRules(t *testing.T) {
	for _, tc := range []struct{ name, snat, want string }{
		{"listed ports", "    - {from: 10.10.0.20, wan_ip: 203.0.113.2, static_ports: true, ports: [5060, '10000-20000']}\n",
			`oifname "wan0" ip saddr 10.10.0.20/32 meta l4proto { tcp, udp } th sport { 5060, 10000-20000 } counter snat ip to 203.0.113.2`},
		{"one host, no ports", "    - {from: 10.10.0.20/32, wan_ip: 203.0.113.2, static_ports: true}\n",
			`oifname "wan0" ip saddr 10.10.0.20/32 meta l4proto { tcp, udp } counter snat ip to 203.0.113.2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nft := nft(natModel(t, "", tc.snat, ""))
			post := chainText(t, nft, "chain postrouting {")
			i := strings.Index(post, tc.want)
			if i < 0 {
				t.Fatalf("missing %q in\n%s", tc.want, post)
			}
			if strings.Contains(post, "random") || strings.Contains(post, "persistent") {
				t.Error("a randomising flag on a static port rule")
			}
			if g := strings.Index(post, "@lan_nets"); g >= 0 && g < i {
				t.Errorf("the static port rule comes after the general masquerade:\n%s", post)
			}
		})
	}
}

// TestNAT_RRT_RoutedForward: a forward to a host behind a route leaves on the route's zone (office, v20), on its interface (v20), not on every LAN; a forward to a LAN host keeps its interface (v30).
func TestNAT_RRT_RoutedForward(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-multi-lan.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b) + "\nschema_version: 2\nroutes:\n  - {to: 10.77.0.0/16, via: 10.20.0.2}\n"
	s = strings.Replace(s, "firewall:\n", "firewall:\n  port_forwards:\n    - {proto: tcp, port: 443, to: 10.77.0.10, to_port: 443}\n    - {proto: tcp, port: 8443, to: 10.30.0.20, to_port: 443}\n", 1)
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	out := nft(m)
	for _, want := range []string{
		`iifname "wan0" oifname "v20" ip daddr 10.77.0.10 tcp dport 443 ct status dnat counter accept`,
		`iifname "wan0" oifname "v30" ip daddr 10.30.0.20 tcp dport 443 ct status dnat counter accept`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the ruleset lacks\n  %s\nin\n%s", want, out)
		}
	}
}

// TestAntispoof_RRT1_Q_RT1_RoutedNetworkIsASource: the route's network joins the allowed sources of the LAN that carries it (office, v20) and of no other LAN.
func TestAntispoof_RRT1_Q_RT1_RoutedNetworkIsASource(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-multi-lan.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b) + "\nschema_version: 2\nroutes:\n  - {to: 10.77.0.0/16, via: 10.20.0.2}\n"
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	asp := chainText(t, nft(m), "chain antispoof")
	for _, ln := range strings.Split(asp, "\n") {
		if !strings.Contains(ln, "spoofed IPv4 source") {
			continue
		}
		has := strings.Contains(ln, "10.77.0.0/16")
		if want := strings.Contains(ln, `iifname "v20"`); has != want {
			t.Errorf("10.77.0.0/16 allowed=%v, want %v on: %s", has, want, ln)
		}
	}
	if !strings.Contains(asp, "10.77.0.0/16") {
		t.Errorf("the route network is in no anti-spoof rule:\n%s", asp)
	}
}
