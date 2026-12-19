// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"os"
	"strings"
	"testing"
)

// TestNetns_RFW55_RFW56_RulesComeFirstAndFirstMatchWins loads the standalone example in schema 2 with firewall rules (Q-FW-21 phase 1) into a router
// wired to an ISP host and a LAN, and probes it on a real kernel:
//   - a block rule on lan0 stops what the preset lan_to_wan allows (tcp/80 to the internet); the control, udp to the same host, still passes;
//   - first match wins: a pass for one LAN host to tcp/81, before a block of tcp/81, lets that host through and not the other;
//   - a pass rule on wan0 to self opens what wan_to_local does not (tcp/8080 on the box); ssh from the WAN stays refused;
//   - a block of everything to the box from lan0 leaves ssh open (the lock-out guard, R-FW-56) and closes tcp/8080 and ping.
func TestNetns_RFW55_RFW56_RulesComeFirstAndFirstMatchWins(t *testing.T) {
	l := newLab(t)
	wan := l.wire(isp("10.10.0.0/24 via 203.0.113.2"))
	lan := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24", "10.10.0.10/24"}, via: "10.10.0.1"})
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", `firewall:
  rules:
    - {id: r-web, interface: lan0, action: block, proto: tcp, to: 198.51.100.10, ports: 80}
    - {id: r-one, interface: lan0, action: pass, proto: tcp, from: 10.10.0.10, to: 198.51.100.10, ports: 81}
    - {id: r-81, interface: lan0, action: block, proto: tcp, ports: 81}
    - {id: r-wan, interface: wan0, action: pass, proto: tcp, to: self, ports: 8080}
    - {id: r-box, interface: lan0, action: block, to: self}
`, 1) + "schema_version: 2\n"
	l.loadDoc(doc, "standalone with rules")

	l.serve(l.router, "tcp", "0.0.0.0:22")
	l.serve(l.router, "tcp", "0.0.0.0:8080")
	l.serve(wan, "tcp", "198.51.100.10:80")
	l.serve(wan, "tcp", "198.51.100.10:81")
	l.serve(wan, "udp", "198.51.100.10:5300")

	t.Run("a rule before the preset", func(t *testing.T) {
		_, err := l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:80")
		expect(t, "lan -> internet tcp/80 (r-web blocks what lan_to_wan allows)", "", err, false, "")
		saw, err := l.probe(lan, "udp", "10.10.0.50", "198.51.100.10:5300")
		expect(t, "lan -> internet udp (control: the preset still allows it)", saw, err, true, "remote=203.0.113.2")
	})
	t.Run("first match wins", func(t *testing.T) {
		saw, err := l.probe(lan, "tcp", "10.10.0.10", "198.51.100.10:81")
		expect(t, "10.10.0.10 -> tcp/81 (r-one before r-81)", saw, err, true, "remote=203.0.113.2")
		_, err = l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:81")
		expect(t, "10.10.0.50 -> tcp/81 (r-81)", "", err, false, "")
	})
	t.Run("a pass rule to self", func(t *testing.T) {
		saw, err := l.probe(wan, "tcp", "203.0.113.1", "203.0.113.2:8080")
		expect(t, "wan -> box tcp/8080 (r-wan)", saw, err, true, "")
		_, err = l.probe(wan, "tcp", "203.0.113.1", "203.0.113.2:22")
		expect(t, "wan -> box ssh (control: still refused)", "", err, false, "")
	})
	t.Run("the lock-out guard", func(t *testing.T) {
		saw, err := l.probe(lan, "tcp", "10.10.0.50", "10.10.0.1:22")
		expect(t, "lan -> box ssh (the guard, before r-box)", saw, err, true, "")
		_, err = l.probe(lan, "tcp", "10.10.0.50", "10.10.0.1:8080")
		expect(t, "lan -> box tcp/8080 (r-box)", "", err, false, "")
		expect(t, "lan -> box icmp (r-box blocks what lan_to_local allows)", "", l.ping(lan, "10.10.0.50", "10.10.0.1"), false, "")
	})
}
