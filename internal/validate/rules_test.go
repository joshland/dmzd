// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// rulesDoc is the standalone example (WAN wan0 203.0.113.2/29, LAN lan0 10.10.0.1/24) in schema 2 with fw added under firewall: and tail appended.
func rulesDoc(t *testing.T, fw, tail string) []string {
	t.Helper()
	base := routesBase(t)
	if fw != "" {
		base = strings.Replace(base, "firewall:\n", "firewall:\n"+fw, 1)
	}
	doc, err := config.Parse([]byte(base + "\nschema_version: 2\n" + tail))
	if err != nil {
		t.Fatal(err)
	}
	return Validate(doc)
}

// TestRules_RFW52_RFW53_RFW54_Validation covers firewall.aliases, firewall.groups and firewall.rules (Q-FW-21 phase 1): what is accepted and each refusal.
func TestRules_RFW52_RFW53_RFW54_Validation(t *testing.T) {
	al := "  aliases:\n    - {name: web, type: host, items: [10.10.0.20, '2001:db8::20']}\n    - {name: nets, type: network, items: [10.50.0.0/16]}\n    - {name: webp, type: port, items: [80, 443, 8000-8080]}\n"
	up := "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:06'}, address: dhcp}\n"
	pi := "interfaces:\n  - {name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24]}\n"
	r := func(rules ...string) string { return "  rules:\n    - " + strings.Join(rules, "\n    - ") + "\n" }
	for _, tc := range []struct{ name, fw, tail, want string }{
		{"aliases and rules", al + r("{id: r-1, interface: lan0, action: pass, proto: tcp, from: lan0, to: web, ports: webp, log: true, comment: desktops}",
			"{interface: wan0, action: block, from: nets}", "{interface: lan0, action: reject, proto: udp, to: self, ports: [53, 123], from_ports: 1024-65535}",
			"{interface: [lan0, wan0], action: pass, proto: icmp, from: '!10.10.0.9', enabled: false}"), "", ""},
		{"a group", "  groups:\n    inside: [lan0, ens21]\n" + r("{interface: inside, action: pass, to: any}"), pi, ""},
		{"an uplink and a plain interface", r("{interface: wan1, action: block}", "{interface: ens21, action: pass, from: ens21, to: self}"), up + pi, ""},
		{"schema 1", "", "", ""}, // filled below
		{"alias bad name", "  aliases:\n    - {name: Web, type: host, items: [10.0.0.1]}\n", "", "firewall.aliases[0].name: must be lowercase"},
		{"alias reserved", "  aliases:\n    - {name: self, type: host, items: [10.0.0.1]}\n", "", "firewall.aliases[0].name: 'self' is reserved"},
		{"alias interface name", "  aliases:\n    - {name: lan0, type: host, items: [10.0.0.1]}\n", "", "'lan0' is an interface name"},
		{"alias twice", "  aliases:\n    - {name: a, type: host, items: [10.0.0.1]}\n    - {name: a, type: host, items: [10.0.0.2]}\n", "", "firewall.aliases[1].name: 'a' is already the name of firewall.aliases[0]"},
		{"alias type", "  aliases:\n    - {name: a, type: url, items: [x]}\n", "", "firewall.aliases[0].type: must be host, network or port"},
		{"alias empty", "  aliases:\n    - {name: a, type: host, items: []}\n", "", "firewall.aliases[0].items: must be a list of 1 to 4096"},
		{"host alias with a network", "  aliases:\n    - {name: a, type: host, items: [10.0.0.0/24]}\n", "", "firewall.aliases[0].items[0]: '10.0.0.0/24' is not an address"},
		{"network with host bits", "  aliases:\n    - {name: a, type: network, items: [10.0.0.1/24]}\n", "", "is not an address or a network without host bits"},
		{"nested alias", "  aliases:\n    - {name: a, type: host, items: [10.0.0.1]}\n    - {name: b, type: host, items: [a]}\n", "", "firewall.aliases[1].items[0]: an alias names no other alias"},
		{"port alias out of range", "  aliases:\n    - {name: a, type: port, items: [70000]}\n", "", "firewall.aliases[0].items: port 70000 out of range"},
		{"group of one", "  groups:\n    g: [lan0]\n", "", "firewall.groups.g: must be a list of 2 to 32"},
		{"group unknown interface", "  groups:\n    g: [lan0, eth9]\n", "", "firewall.groups.g[1]: 'eth9' is not an interface a rule may name"},
		{"group alias clash", al + "  groups:\n    web: [lan0, wan0]\n", "", "firewall.groups.web: 'web' is already the name of firewall.aliases[0]"},
		{"no interface", r("{action: pass}"), "", "firewall.rules[0].interface: required"},
		{"unknown interface", r("{interface: eth9, action: pass}"), "", "firewall.rules[0].interface: 'eth9' is not an interface a rule may name or a group"},
		{"group in a list", "  groups:\n    g: [lan0, wan0]\n" + r("{interface: [g, lan0], action: pass}"), "", "a group is named alone"},
		{"no action", r("{interface: lan0}"), "", "firewall.rules[0].action: required: pass, block or reject"},
		{"bad proto", r("{interface: lan0, action: pass, proto: sctp}"), "", "firewall.rules[0].proto: must be any"},
		{"ports without proto", r("{interface: lan0, action: pass, ports: 80}"), "", "firewall.rules[0].ports: only with proto tcp, udp or tcp/udp"},
		{"ports bad", r("{interface: lan0, action: pass, proto: tcp, ports: http}"), "", "'http' is not a port, a range or a port alias"},
		{"host alias as ports", al + r("{interface: lan0, action: pass, proto: tcp, ports: web}"), "", "'web' is not a port, a range or a port alias"},
		{"port alias as address", al + r("{interface: lan0, action: pass, to: webp}"), "", "firewall.rules[0].to: 'webp' is a port alias"},
		{"self as source", r("{interface: lan0, action: pass, from: self}"), "", "firewall.rules[0].from: self is only a destination"},
		{"not self", r("{interface: lan0, action: pass, to: '!self'}"), "", "'!self' is not supported"},
		{"not in a list", r("{interface: lan0, action: pass, from: ['!10.0.0.1', 10.0.0.2]}"), "", "'!' is for a single value"},
		{"bad address", r("{interface: lan0, action: pass, from: 10.0.0.1/8}"), "", "firewall.rules[0].from: '10.0.0.1/8' is not an address, a network without host bits"},
		{"dhcp network", r("{interface: lan0, action: pass, to: wan1}"), up, "'wan1' has no configured network"},
		{"no common family", r("{interface: lan0, action: pass, proto: ipv6-icmp, from: 10.0.0.0/8}"), "", "firewall.rules[0]: from, to and proto have no address family in common"},
		{"v4 to v6", r("{interface: lan0, action: pass, from: 10.0.0.0/8, to: '2001:db8::/32'}"), "", "no address family in common"},
		{"id twice", r("{id: r-1, interface: lan0, action: pass}", "{id: r-1, interface: lan0, action: block}"), "", "firewall.rules[1].id: 'r-1' is already the id of firewall.rules[0]"},
		{"bad id", r("{id: 'r 1', interface: lan0, action: pass}"), "", "firewall.rules[0].id: must be letters"},
		{"schedule", r("{interface: lan0, action: pass, schedule: office}"), "", "firewall.rules[0].schedule: comes with Q-FW-21 phase 3"},
		{"gateway", r("{interface: lan0, action: pass, gateway: wan1}"), "", "firewall.rules[0].gateway: comes with Q-FW-21 phase 4"},
		{"unknown key", r("{interface: lan0, action: pass, quick: true}"), "", "firewall.rules[0].quick: unknown key"},
		{"log not bool", r("{interface: lan0, action: pass, log: yes please}"), "", "firewall.rules[0].log: must be true or false"},
	} {
		if tc.name == "schema 1" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(rulesDoc(t, tc.fw, tc.tail), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
	doc, err := config.Parse([]byte(strings.Replace(routesBase(t), "firewall:\n", "firewall:\n"+r("{interface: lan0, action: pass}"), 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "firewall.rules: needs schema_version: 2") {
		t.Errorf("schema 1: got %q", got)
	}
}

// TestRules_QNET12_DummyIsNoRuleInterface: nothing arrives on a dummy loopback, so a rule or a group may not name it as an interface; `to:` its address
// or the dummy's name (its address) stays valid, since every rule is in the input chain too (R-FW-55).
func TestRules_QNET12_DummyIsNoRuleInterface(t *testing.T) {
	lo := "interfaces:\n  - {name: lo1, kind: dummy, addresses: [10.255.0.1/32]}\n"
	for _, tc := range []struct{ name, fw, want string }{
		{"to its address", "  rules:\n    - {interface: lan0, action: pass, proto: tcp, to: 10.255.0.1, ports: 179}\n", ""},
		{"to its name", "  rules:\n    - {interface: lan0, action: pass, to: lo1}\n", ""},
		{"as the interface", "  rules:\n    - {interface: lo1, action: pass}\n", "firewall.rules[0].interface: 'lo1' is a dummy loopback: nothing arrives on it"},
		{"in a list", "  rules:\n    - {interface: [lan0, lo1], action: pass}\n", "'lo1' is a dummy loopback"},
		{"in a group", "  groups:\n    edge: [lan0, lo1]\n", "firewall.groups.edge[1]: 'lo1' is a dummy loopback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(rulesDoc(t, tc.fw, lo), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
