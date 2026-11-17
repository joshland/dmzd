// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"os"
	"testing"
)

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

// bgpLabDoc is the standalone example with one BGP neighbor on its LAN (10.10.0.2, AS 64513): the firewall has to admit the session and to forward within the
// zone, because the networks the neighbor announces are behind the same interface (R-RTG-5).
const bgpLabDoc = `
schema_version: 2
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.10.0.2, asn: 64513, source: lan0, import: bgp-in}
  filters:
    - name: bgp-in
      rules:
        - {match: 10.200.1.0/24, action: accept}
`

// bgpLab builds the lab of R-RTG5's firewall tests: the box (the standalone example plus extra) with a LAN client and, on the same L2, a second host that plays the
// BGP neighbor and holds a far network (an address on its lo) behind it. It returns the lab, the client's namespace and the neighbor's.
func bgpLab(t *testing.T, extra string) (*lab, string, string) {
	l := newLab(t)
	l.wire(isp())
	client := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24"}, via: "10.10.0.1"})
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")
	core := l.ns("core")
	l.mk(core)
	l.run("ip", "-n", client, "link", "add", "mv0", "link", "eth0", "type", "macvlan", "mode", "bridge")
	l.run("ip", "-n", client, "link", "set", "mv0", "netns", core)
	l.run("ip", "-n", core, "addr", "add", "10.10.0.2/24", "dev", "mv0")
	l.run("ip", "-n", core, "link", "set", "mv0", "up")
	l.run("ip", "-n", core, "addr", "add", "10.200.1.10/32", "dev", "lo")
	l.run("ip", "-n", core, "route", "add", "10.10.0.50/32", "via", "10.10.0.1", "dev", "mv0") // the way back goes through the router, as on the rig
	l.run("ip", "-n", l.router, "route", "add", "10.200.1.0/24", "via", "10.10.0.2")           // what BGP would install
	for _, k := range []string{"all", "default", "lan0"} {                                     // R-NET-7: dmzd never sends redirects, so the client keeps going through the box
		l.in(l.router, "sysctl", "-qw", "net.ipv4.conf."+k+".send_redirects=0")
	}
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	l.loadDoc(string(b)+extra, "standalone")
	l.serve(l.router, "tcp", "0.0.0.0:179")
	l.serve(core, "tcp", "10.200.1.10:7000")
	return l, client, core
}

// TestNetns_RRTG5_BGPThroughTheFirewall loads the rendered ruleset of the standalone example plus `routing.bgp` into the router and probes it: the neighbor reaches
// tcp 179, nobody else on the LAN does, and a LAN client reaches a network that only the neighbor knows (a host behind it) through the router. The route to the far
// network is installed by hand: BIRD is not part of this test, the firewall is.
func TestNetns_RRTG5_BGPThroughTheFirewall(t *testing.T) {
	l, client, core := bgpLab(t, bgpLabDoc)
	saw, err := l.probe(core, "tcp", "10.10.0.2", "10.10.0.1:179")
	expect(t, "neighbor -> box tcp/179", saw, err, true, "remote=10.10.0.2")
	_, err = l.probe(client, "tcp", "10.10.0.50", "10.10.0.1:179")
	expect(t, "another LAN host -> box tcp/179 (not a neighbor)", "", err, false, "")
	saw, err = l.probe(client, "tcp", "10.10.0.50", "10.200.1.10:7000")
	expect(t, "client -> a network behind the neighbor, through the box", saw, err, true, "remote=10.10.0.50")
}

// TestNetns_RRTG5_NoBGPNoRule is the control of the test above: the same lab without `routing.bgp` admits neither the session nor the within-zone forward.
func TestNetns_RRTG5_NoBGPNoRule(t *testing.T) {
	l, client, core := bgpLab(t, "")
	_, err := l.probe(core, "tcp", "10.10.0.2", "10.10.0.1:179")
	expect(t, "no BGP: the same host -> box tcp/179", "", err, false, "")
	_, err = l.probe(client, "tcp", "10.10.0.50", "10.200.1.10:7000")
	expect(t, "no BGP: client -> the far network (no within-zone forward)", "", err, false, "")
}
