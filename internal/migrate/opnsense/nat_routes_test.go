// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// natRoutesRes converts testdata/nat-routes.xml, which holds the route, NAT and alias shapes of R-MIG-6 and R-MIG-10.
func natRoutesRes(t *testing.T) *Result {
	t.Helper()
	res := convertFile(t, "testdata/nat-routes.xml", Options{MACs: testMACs, Source: "nat-routes.xml"})
	if len(res.Report.Errors) > 0 {
		t.Fatalf("gateway.yml should validate, got %v\n%s", res.Report.Errors, res.YAML)
	}
	return res
}

// TestConvert_RMIG10_StaticRoutes: an enabled route with a next hop on a written LAN zone becomes `routes:`; the rest is listed with the reason.
func TestConvert_RMIG10_StaticRoutes(t *testing.T) {
	res := natRoutesRes(t)
	md := res.Report.Markdown()
	for _, want := range []string{
		"routes:\n- to: 10.88.0.0/16\n  via: 10.20.0.9\n  name: core\n- to: 10.78.0.0/16\n  via: 10.20.0.9\n  name: by address\n", // gateway name and address
	} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	for _, want := range []string{
		`"not on a LAN": the next hop 192.0.2.9 is not inside a LAN zone the migrator wrote`,
		`"over the LAN": 10.20.0.0/16 overlaps the LAN zone lan0`,
		`"host bits": ` + "`10.81.7.0/16`" + ` has host bits set`,
		"2 route(s) as `routes:`",
		"1 disabled route(s) left out",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "static route(s): dmzd v1") || strings.Contains(md, "10.80.0.0") {
		t.Errorf("the route line is still the old one, or a disabled route was written\n%s", md)
	}
}

// TestConvert_RMIG6_PortForwardsSourceAndRanges: a source network or alias becomes `from`, a port range is the schema's 'low-high', a target behind
// a mapped route is accepted, and a range forwarded to another range or negated is reported.
func TestConvert_RMIG6_PortForwardsSourceAndRanges(t *testing.T) {
	res := natRoutesRes(t)
	y, md := res.YAML, res.Report.Markdown()
	for _, want := range []string{
		"port: 443\n    to: 10.20.0.70\n    from:\n    - 10.0.0.0/8\n    - 192.168.1.0/24\n", // a network alias with two entries
		"port: 1000-2000\n    to: 10.20.0.71\n    from:\n    - 203.0.113.50\n",               // a range, a host source
		"port: 8080\n    to: 10.88.0.5\n",                                                    // behind the route
		"port: 2000-2100\n    to: 10.20.0.72\n",                                              // a port alias with a range
		"port: 53\n    to: 10.20.0.72\n",                                                     // and its single port
	} {
		if !strings.Contains(y, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, y)
		}
	}
	for _, want := range []string{
		`"range to other ports": a port range is forwarded to the same range`,
		`"negated destination": negated source or destination`,
		`"source port": restricted to a source port`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q\n%s", want, md)
		}
	}
	if strings.Contains(y, "port: 3000") || strings.Contains(y, "port: 444") || strings.Contains(y, "port: 445") {
		t.Errorf("an unmappable forward was written\n%s", y)
	}
}

// TestConvert_RMIG6_OutboundNAT: a network source leaves one WAN address (to a destination network when there is one); a static-port rule keeps its
// source ports, with the ports the rule names; the other shapes are reported with the reason.
func TestConvert_RMIG6_OutboundNAT(t *testing.T) {
	res := natRoutesRes(t)
	y, md := res.YAML, res.Report.Markdown()
	for _, want := range []string{
		"- from: 10.20.0.0/24\n    wan_ip: 203.0.113.2\n    to: 198.51.100.0/24\n",                                         // a destination network
		"- from: 10.20.0.60\n    wan_ip: 203.0.113.2\n    static_ports: true\n    ports:\n    - 5060\n    - 10000-20000\n", // static ports from an alias
		"- from: 10.20.0.61\n    wan_ip: 203.0.113.2\n    static_ports: true\n",                                            // one host, no ports named
	} {
		if !strings.Contains(y, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, y)
		}
	}
	for _, want := range []string{
		`"static net": static source ports without named ports are migrated only when the source is one host`,
		`"outside lan": the source 192.0.2.0/24 is not inside a LAN network`,
		`"negated": negated source or destination`,
		`"dest port": a destination port cannot be matched by SNAT`,
		`"lan to partner": 10.20.0.0/24 leaves as 203.0.113.2`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q\n%s", want, md)
		}
	}
	if strings.Contains(y, "interface address") || strings.Contains(md, "interface address") {
		t.Errorf("a rule that uses the interface address was written or reported\n%s", md)
	}
}

// TestConvert_RMIG6_RoutedTargetAndLANGate: the port forward's target check accepts a mapped route's destination (R-RT-3) and refuses an address that
// is on neither a LAN zone nor a mapped route.
func TestConvert_RMIG6_RoutedTargetAndLANGate(t *testing.T) {
	c := &conv{routeNets: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16"), netip.MustParsePrefix("10.78.0.0/16")}}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"10.88.0.5", true},
		{"10.78.200.1", true},
		{"10.79.0.5", false},
		{"not an address", false},
	} {
		if got := c.inRoute(tc.ip); got != tc.want {
			t.Errorf("inRoute(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if (&conv{}).inRoute("10.88.0.5") {
		t.Error("no route mapped: nothing is behind a route")
	}
}

// R-MIG-6, Q-FW-10: a static-port outbound NAT rule on the interface address is a review note, not "not migrated": dmzd's default masquerade keeps
// the source ports already.
func TestConvert_RMIG6_StaticPortsOnTheInterfaceAddress(t *testing.T) {
	b, err := os.ReadFile("testdata/nat-routes.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "    </outbound>", `      <rule><interface>wan</interface><ipprotocol>inet</ipprotocol><staticnatport>1</staticnatport><source><network>10.20.0.62</network></source><destination><any>1</any></destination><descr>console</descr></rule>
    </outbound>`, 1)
	res, err := Convert([]byte(x), Options{Source: "x.xml"})
	if err != nil {
		t.Fatal(err)
	}
	var hit bool
	for _, it := range res.Report.Items {
		if strings.HasPrefix(it.Text, `"console": static source ports on the WAN's own address: nothing to write`) {
			hit = it.Level == Review
		}
	}
	if !hit {
		t.Errorf("no review note for the rule:\n%s", res.Report.Markdown())
	}
	if strings.Contains(res.YAML, "10.20.0.62") {
		t.Errorf("the rule was written:\n%s", res.YAML)
	}
}

// R-MIG-6 (report-63; owner, 2026-11-25: "we should suggest defaults to have icmp available on wan for default installs").
// TestConvert_QMIG6_Report63_WanToLocalFromTheRules: report-63 (2026-11-25) kept dmzd's default `wan_to_local: [icmp]`; Q-MIG-6 A (2026-12-24) replaced
// it: the WAN answers what the export's WAN rules admitted (they are migrated as rules, in the input chain too), so `wan_to_local` is empty and the
// report says how to answer ping.
func TestConvert_QMIG6_Report63_WanToLocalFromTheRules(t *testing.T) {
	res := natRoutesRes(t)
	if !strings.Contains(res.YAML, "  wan_to_local: []\n") {
		t.Errorf("gateway.yml keeps dmzd's default on the WAN:\n%s", res.YAML)
	}
	if md := res.Report.Markdown(); !strings.Contains(md, "`wan_to_local: []`") || !strings.Contains(md, "wan_to_local: [icmp]") || !strings.Contains(md, "Q-MIG-6") {
		t.Errorf("report lacks the WAN row:\n%s", md)
	}
}

// report-166: a field export's outbound NAT. A source behind a migrated route is migrated (R-NAT-7 lets SNAT reach networks behind a zone's
// router); OPNsense's outbound NAT keeps a static rule's source ports in <sourceport>, not <source><port>, so a host's static ports for some ports and
// its plain rule for the rest become two entries that validate; a loopback with a routable address (lo1, not lo0) is reported, not dropped silently.
func TestConvert_Report166_RoutedSNATSourcePortAndLoopback(t *testing.T) {
	res := natRoutesRes(t) // it validates: the two entries of 10.20.0.63 are not "already pinned"
	y, md := res.YAML, res.Report.Markdown()
	for _, want := range []string{
		"- from: 10.88.5.0/24\n    wan_ip: 203.0.113.2\n",
		"- from: 10.20.0.63\n    wan_ip: 203.0.113.2\n    static_ports: true\n    ports:\n    - 5060\n    - 10000-20000\n  - from: 10.20.0.63\n    wan_ip: 203.0.113.2\n",
	} {
		if !strings.Contains(y, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, y)
		}
	}
	if !strings.Contains(md, "`lo1` (Lo1) 10.255.0.1/32: a dummy interface `lo1` in `interfaces` (Q-NET-12)") || strings.Contains(md, "`lo0`") {
		t.Errorf("the report must name lo1, and not lo0\n%s", md)
	}
	if !strings.Contains(y, "interfaces:\n- name: lo1\n  kind: dummy\n  addresses:\n  - 10.255.0.1/32\n") { // Q-NET-12
		t.Errorf("the loopback is not a dummy interface\n%s", y)
	}
}
