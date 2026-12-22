// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// The rule matrix (Q-FW-21 phase 1, R-FW-52 to R-FW-56, R-FW-51): every feature of a filter rule, each against real packets on a real kernel, with a
// control that differs in the one property the rule matches on. The example's ruleset is loaded with these rules into a router wired to an ISP host
// (two far servers, .10 and .20), the LAN, and a plain interface (ens21, storage) with an IPv4 and an IPv6 address.
//
// A verdict is what the client saw: "pass" (answered), "drop" (nothing came back: a timeout) or "reject" (refused at once: a TCP reset or an ICMP error).

const matrixRules = `firewall:
  aliases:
    - {name: web_hosts, type: host, items: [198.51.100.20]}
    - {name: lab_net, type: network, items: [10.10.0.0/28]}
    - {name: alt_ports, type: port, items: [83, 8000-8010]}
    - {name: admins, type: host, items: [203.0.113.1]}
  groups:
    edge: [lan0, ens21]
  rules:
    - {id: m-host, interface: lan0, action: block, proto: tcp, to: web_hosts, ports: 80}
    - {id: m-net, interface: lan0, action: block, proto: tcp, from: lab_net, ports: 82}
    - {id: m-port, interface: lan0, action: block, proto: tcp, ports: alt_ports}
    - {id: m-neg, interface: lan0, action: block, proto: tcp, to: "!198.51.100.10", ports: 88}
    - {id: m-rej, interface: lan0, action: reject, proto: tcp, ports: 89}
    - {id: m-rejudp, interface: lan0, action: reject, proto: udp, ports: 5302}
    - {id: m-sport, interface: lan0, action: block, proto: tcp, from_ports: 40000-40010, ports: 93}
    - {id: m-off, interface: lan0, action: block, proto: tcp, ports: 90, enabled: false}
    - {id: m-list, interface: lan0, action: block, proto: tcp, ports: [94, 95]}
    - {id: m-icmp, interface: lan0, action: block, proto: icmp, to: 198.51.100.10}
    - {id: m-grp, interface: edge, action: pass, proto: tcp, to: self, ports: 8081}
    - {id: m-plain, interface: ens21, action: pass, proto: tcp, to: 198.51.100.10, ports: 91}
    - {id: m-v6, interface: ens21, action: pass, proto: tcp, to: self, ports: 8082}
    - {id: m-wan, interface: wan0, action: pass, proto: tcp, from: admins, to: self, ports: 8084}
`

const matrixIfaces = `interfaces:
  - {name: ens21, match: {mac: "aa:bb:cc:dd:ee:05"}, addresses: [10.20.0.1/24, "2001:db8:20::1/64"]}
schema_version: 2
`

// verdict reads a probe's outcome.
func verdict(err error) string {
	switch {
	case err == nil:
		return "pass"
	case strings.Contains(err.Error(), "timeout"):
		return "drop"
	default:
		return "reject"
	}
}

func TestNetns_RFW54_RuleMatrix(t *testing.T) {
	l := newLab(t)
	wan := l.wire(seg{name: "isp", rif: "wan0", raddr: "203.0.113.2/29", addrs: []string{"203.0.113.1/29"},
		lo: []string{"198.51.100.10/32", "198.51.100.20/32"}, route: []string{"10.10.0.0/24 via 203.0.113.2", "10.20.0.0/24 via 203.0.113.2"}})
	lan := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24", "10.10.0.10/24"}, via: "10.10.0.1"})
	sto := l.wire(seg{name: "sto", rif: "ens21", raddr: "10.20.0.1/24", addrs: []string{"10.20.0.5/24"}, via: "10.20.0.1"})
	l.run("ip", "-n", l.router, "addr", "add", "2001:db8:20::1/64", "dev", "ens21", "nodad")
	l.run("ip", "-n", sto, "addr", "add", "2001:db8:20::5/64", "dev", "eth0", "nodad")
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")

	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	rules, noReject := matrixRules, ""
	if !l.canReject() { // a host whose module directory is gone after a kernel update: the reject rows are skipped, the rest still runs
		noReject = "this kernel cannot load nft's reject expressions (nft_reject_inet missing)"
		var keep []string
		for _, line := range strings.Split(rules, "\n") {
			if !strings.Contains(line, "action: reject") {
				keep = append(keep, line)
			}
		}
		rules = strings.Join(keep, "\n")
	}
	doc := strings.Replace(string(b), "firewall:\n", rules, 1) + matrixIfaces
	l.loadDoc(doc, "standalone with the rule matrix")

	for _, p := range []string{"80", "82", "83", "88", "89", "90", "91", "92", "93", "94", "95", "96", "8005", "8011"} {
		l.serve(wan, "tcp", "198.51.100.10:"+p)
	}
	for _, p := range []string{"80", "88"} {
		l.serve(wan, "tcp", "198.51.100.20:"+p)
	}
	l.serve(wan, "udp", "198.51.100.10:5301")
	l.serve(wan, "udp", "198.51.100.10:5302")
	for _, p := range []string{"8081", "8083", "8084"} {
		l.serve(l.router, "tcp", "0.0.0.0:"+p)
	}
	l.serve(l.router, "tcp", "[2001:db8:20::1]:8082") // :8083 is the dual-stack listener above

	tcp := func(ns, src, dst string) func() error {
		return func() error { _, err := l.probe(ns, "tcp", src, dst); return err }
	}
	udp := func(ns, src, dst string) func() error {
		return func() error { _, err := l.probe(ns, "udp", src, dst); return err }
	}
	sport := func(src string, port int, dst string) func() error {
		return func() error { _, err := l.probeFrom(lan, src, port, dst); return err }
	}
	ping := func(ns, src, dst string) func() error { return func() error { return l.ping(ns, src, dst) } }

	for _, c := range []struct {
		name, want string
		probe      func() error
	}{
		// R-FW-52 a host alias: the alias's host is blocked, the other far server is not
		{"host alias: to web_hosts tcp/80", "drop", tcp(lan, "10.10.0.50", "198.51.100.20:80")},
		{"host alias control: another host tcp/80", "pass", tcp(lan, "10.10.0.50", "198.51.100.10:80")},
		// R-FW-52 a network alias as the source
		{"network alias: from lab_net (10.10.0.10) tcp/82", "drop", tcp(lan, "10.10.0.10", "198.51.100.10:82")},
		{"network alias control: from 10.10.0.50, outside it", "pass", tcp(lan, "10.10.0.50", "198.51.100.10:82")},
		// R-FW-52 a port alias: a single port and a range, and a port just outside the range
		{"port alias: tcp/83", "drop", tcp(lan, "10.10.0.50", "198.51.100.10:83")},
		{"port alias: tcp/8005 inside 8000-8010", "drop", tcp(lan, "10.10.0.50", "198.51.100.10:8005")},
		{"port alias control: tcp/8011 past the range", "pass", tcp(lan, "10.10.0.50", "198.51.100.10:8011")},
		// R-FW-54 a list of ports
		{"port list: tcp/94", "drop", tcp(lan, "10.10.0.50", "198.51.100.10:94")},
		{"port list: tcp/95", "drop", tcp(lan, "10.10.0.50", "198.51.100.10:95")},
		{"port list control: tcp/96", "pass", tcp(lan, "10.10.0.50", "198.51.100.10:96")},
		// R-FW-54 "!" negates the destination
		{"negation: to !198.51.100.10 (that is .20) tcp/88", "drop", tcp(lan, "10.10.0.50", "198.51.100.20:88")},
		{"negation control: to .10 itself tcp/88", "pass", tcp(lan, "10.10.0.50", "198.51.100.10:88")},
		// R-FW-55 reject answers at once; block is silent
		{"reject tcp/89: a reset", "reject", tcp(lan, "10.10.0.50", "198.51.100.10:89")},
		{"reject udp/5302: an ICMP error", "reject", udp(lan, "10.10.0.50", "198.51.100.10:5302")},
		{"udp control: 5301 (beside the rejected 5302)", "pass", udp(lan, "10.10.0.50", "198.51.100.10:5301")},
		// R-FW-54 from_ports matches the source port
		{"from_ports: source port 40005 to tcp/93", "drop", sport("10.10.0.50", 40005, "198.51.100.10:93")},
		{"from_ports control: source port 41000", "pass", sport("10.10.0.50", 41000, "198.51.100.10:93")},
		// R-FW-54 enabled: false renders nothing
		{"disabled rule: tcp/90 still passes", "pass", tcp(lan, "10.10.0.50", "198.51.100.10:90")},
		// R-FW-54 proto icmp with a destination
		{"icmp: ping to .10", "drop", ping(lan, "10.10.0.50", "198.51.100.10")},
		{"icmp control: ping to .20", "pass", ping(lan, "10.10.0.50", "198.51.100.20")},
		// R-FW-53 a group: the rule is in on each member, and on nothing else
		{"group edge: lan0 to self tcp/8081", "pass", tcp(lan, "10.10.0.50", "10.10.0.1:8081")},
		{"group edge: ens21 to self tcp/8081", "pass", tcp(sto, "10.20.0.5", "10.20.0.1:8081")},
		{"group control: wan0 (not a member) to self tcp/8081", "drop", tcp(wan, "203.0.113.1", "203.0.113.2:8081")},
		{"group control: lan0 to self tcp/8083 (no rule, no preset)", "drop", tcp(lan, "10.10.0.50", "10.10.0.1:8083")},
		// R-FW-51 a plain interface is closed until a rule opens it
		{"plain interface opened: ens21 to .10 tcp/91", "pass", tcp(sto, "10.20.0.5", "198.51.100.10:91")},
		{"plain interface closed: ens21 to .10 tcp/92", "drop", tcp(sto, "10.20.0.5", "198.51.100.10:92")},
		// IPv6 through the same rule model
		{"IPv6: ens21 to self tcp/8082", "pass", tcp(sto, "2001:db8:20::5", "[2001:db8:20::1]:8082")},
		{"IPv6 control: ens21 to self tcp/8083", "drop", tcp(sto, "2001:db8:20::5", "[2001:db8:20::1]:8083")},
		// R-FW-52 a host alias as the source, on the WAN, to self
		{"WAN: from admins to self tcp/8084", "pass", tcp(wan, "203.0.113.1", "203.0.113.2:8084")},
		{"WAN control: from another source to self tcp/8084", "drop", tcp(wan, "198.51.100.10", "203.0.113.2:8084")},
	} {
		t.Run(c.name, func(t *testing.T) {
			if noReject != "" && strings.HasPrefix(c.name, "reject") {
				t.Skip(noReject)
			}
			if got := verdict(c.probe()); got != c.want {
				t.Errorf("%s: got %s, want %s", c.name, got, c.want)
			}
		})
	}

	// R-FW-55: each rule counts its hits in its named counter; a disabled rule has none
	out := l.in(l.router, "nft", "list", "counters", "table", "inet", "dmz")
	counted := []string{"rule_m_host", "rule_m_net", "rule_m_port", "rule_m_sport", "rule_m_icmp", "rule_m_grp", "rule_m_v6", "rule_m_wan"}
	if noReject == "" {
		counted = append(counted, "rule_m_rej")
	}
	for _, name := range counted {
		i := strings.Index(out, "counter "+name+" ")
		if i < 0 || strings.Contains(strings.SplitN(out[i:], "}", 2)[0], "packets 0 ") {
			t.Errorf("counter %s did not count: %s", name, excerpt(out, i))
		}
	}
	if strings.Contains(out, "counter rule_m_off ") {
		t.Error("the disabled rule has a counter")
	}
}

func excerpt(s string, i int) string {
	if i < 0 {
		return "(absent)"
	}
	return fmt.Sprintf("%q", strings.SplitN(s[i:], "}", 2)[0])
}
