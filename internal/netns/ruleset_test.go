// SPDX-License-Identifier: GPL-2.0-only

package netns

import "testing"

// expect checks one probe: allowed must answer (and the answer must say what the server saw when want is not empty), refused must not.
func expect(t *testing.T, name string, saw string, err error, allowed bool, want string) {
	t.Helper()
	switch {
	case allowed && err != nil:
		t.Errorf("%s: should be allowed: %v", name, err)
	case allowed && want != "" && saw != want:
		t.Errorf("%s: the server saw %q, want %q", name, saw, want)
	case !allowed && err == nil:
		t.Errorf("%s: should be refused but was answered (%q)", name, saw)
	}
}

func isp(routes ...string) seg {
	return seg{name: "isp", rif: "wan0", raddr: "203.0.113.2/29", addrs: []string{"203.0.113.1/29"}, lo: []string{"198.51.100.10/32"}, route: routes}
}

// TestNetns_RFW40_StandaloneRuleset loads the rendered ruleset of the standalone example (R-FW-17 input, R-FW-23 forward, R-FW-26 and R-NAT-1 port forward,
// R-NAT-3 masquerade) into a router wired to an ISP host and a LAN, and probes it with TCP, UDP and ICMP. Each refusal has a control that shows the path itself
// works, so a refusal is the ruleset and not the wiring. The same property is checked on the rig (F1-F8, E1-E10); this tier needs no rig.
func TestNetns_RFW40_StandaloneRuleset(t *testing.T) {
	l := newLab(t)
	wan := l.wire(isp("10.10.0.0/24 via 203.0.113.2"))
	lan := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24", "10.10.0.10/24"}, via: "10.10.0.1"})
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")
	l.loadExample("../../reference/examples/gateway-standalone.yml")

	l.serve(l.router, "tcp", "0.0.0.0:22")
	l.serve(l.router, "tcp", "0.0.0.0:8080")
	l.serve(wan, "tcp", "198.51.100.10:80")
	l.serve(wan, "udp", "198.51.100.10:5300")
	l.serve(lan, "tcp", "10.10.0.10:443")

	t.Run("lan to the box", func(t *testing.T) {
		saw, err := l.probe(lan, "tcp", "10.10.0.50", "10.10.0.1:22")
		expect(t, "lan -> box ssh", saw, err, true, "")
		_, err = l.probe(lan, "tcp", "10.10.0.50", "10.10.0.1:8080")
		expect(t, "lan -> box tcp/8080 (not in lan_to_local)", "", err, false, "")
		expect(t, "lan -> box icmp", "", l.ping(lan, "10.10.0.50", "10.10.0.1"), true, "")
	})
	t.Run("wan to the box", func(t *testing.T) {
		expect(t, "wan -> box icmp", "", l.ping(wan, "203.0.113.1", "203.0.113.2"), true, "")
		_, err := l.probe(wan, "tcp", "203.0.113.1", "203.0.113.2:22")
		expect(t, "wan -> box ssh (wan_to_local is icmp only)", "", err, false, "")
	})
	t.Run("nat", func(t *testing.T) {
		saw, err := l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:80")
		expect(t, "lan -> internet tcp, masqueraded", saw, err, true, "remote=203.0.113.2")
		saw, err = l.probe(lan, "udp", "10.10.0.50", "198.51.100.10:5300")
		expect(t, "lan -> internet udp, masqueraded", saw, err, true, "remote=203.0.113.2")
	})
	t.Run("port forward", func(t *testing.T) {
		saw, err := l.probe(wan, "tcp", "198.51.100.10", "203.0.113.2:443")
		expect(t, "wan -> 203.0.113.2:443 forwarded to 10.10.0.10", saw, err, true, "remote=198.51.100.10")
		_, err = l.probe(wan, "tcp", "198.51.100.10", "10.10.0.10:443")
		expect(t, "wan -> 10.10.0.10:443 routed directly (only a forwarded flow is let in)", "", err, false, "")
		_, err = l.probe(wan, "tcp", "198.51.100.10", "203.0.113.2:8443")
		expect(t, "wan -> 203.0.113.2:8443 (no forward)", "", err, false, "")
	})
}

// TestNetns_RFW40_ZonesRuleset does the same for the multi-lan example: office may reach guest, guest may not reach office (R-FW-24), guest has no ssh to the
// box but may ping it and reach the internet through the masquerade (R-FW-17, R-NAT-3). The zones are plain veth segments named as the ruleset names them.
func TestNetns_RFW40_ZonesRuleset(t *testing.T) {
	l := newLab(t)
	wan := l.wire(isp("10.20.0.0/24 via 203.0.113.2", "10.30.0.0/24 via 203.0.113.2"))
	office := l.wire(seg{name: "office", rif: "v20", raddr: "10.20.0.1/24", addrs: []string{"10.20.0.50/24"}, via: "10.20.0.1"})
	guest := l.wire(seg{name: "guest", rif: "v30", raddr: "10.30.0.1/24", addrs: []string{"10.30.0.50/24"}, via: "10.30.0.1"})
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")
	l.loadExample("../../reference/examples/gateway-multi-lan.yml")

	l.serve(l.router, "tcp", "0.0.0.0:22")
	l.serve(wan, "tcp", "198.51.100.10:80")
	l.serve(office, "tcp", "10.20.0.50:7000")
	l.serve(guest, "tcp", "10.30.0.50:7000")

	t.Run("between zones", func(t *testing.T) {
		saw, err := l.probe(office, "tcp", "10.20.0.50", "10.30.0.50:7000")
		expect(t, "office -> guest", saw, err, true, "remote=10.20.0.50")
		_, err = l.probe(guest, "tcp", "10.30.0.50", "10.20.0.50:7000")
		expect(t, "guest -> office", "", err, false, "")
	})
	t.Run("to the box", func(t *testing.T) {
		saw, err := l.probe(office, "tcp", "10.20.0.50", "10.20.0.1:22")
		expect(t, "office -> box ssh", saw, err, true, "")
		_, err = l.probe(guest, "tcp", "10.30.0.50", "10.30.0.1:22")
		expect(t, "guest -> box ssh (guest to_local is dhcp and icmp)", "", err, false, "")
		expect(t, "guest -> box icmp", "", l.ping(guest, "10.30.0.50", "10.30.0.1"), true, "")
	})
	t.Run("to the internet", func(t *testing.T) {
		for name, c := range map[string][2]string{"office": {office, "10.20.0.50"}, "guest": {guest, "10.30.0.50"}} {
			saw, err := l.probe(c[0], "tcp", c[1], "198.51.100.10:80")
			expect(t, name+" -> internet, masqueraded", saw, err, true, "remote=203.0.113.2")
		}
	})
}
