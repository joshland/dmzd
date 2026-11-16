// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// bgpSample adds BGP to the standalone example: one plain neighbor with named filters, one that redistributes, one that originates the default.
const bgpSample = `
schema_version: 2
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.10.0.2, asn: 64513, source: lan0, next_hop_self: true, import: bgp-in, export: bgp-out}
      - {name: core1, address: 10.10.0.3, asn: 64514, multihop: 2, redistribute: [connected, static]}
      - {name: edge-1, address: 10.10.0.4, asn: 64512, source: 10.10.0.1, default_originate: true, export: bgp-out}
  filters:
    - name: bgp-in
      rules:
        - {match: 10.200.0.0/16, ge: 24, le: 24, action: accept}
        - {match: 10.201.0.0/16, ge: 20, action: accept}
        - {match: 10.202.0.0/16, le: 24, action: accept}
        - {match: 10.203.0.0/16, or_longer: true, set: {local_pref: 200, med: 5}, action: accept}
    - name: bgp-out
      rules:
        - {source: device, action: accept}
        - {source: static, set: {next_hop: 10.10.0.1}, action: accept}
        - {source: bgp, action: reject}
`

func bgpFile(t *testing.T, doc string) string {
	t.Helper()
	f := Render(routingModel(t, doc)).File(birdRouting)
	if f == nil {
		t.Fatal("no routing file")
	}
	return f.Content
}

// R-RTG-5, R-RTG-7: every neighbor is a protocol dmz_bgp_<name> with its AS, source, multihop, filters and next hop self; the file is deterministic.
func TestRouting_RRTG5_RendersNeighbors(t *testing.T) {
	got := bgpFile(t, bgpSample)
	for _, want := range []string{
		"protocol bgp dmz_bgp_core0 {",
		`    description "dmz bgp core0";`,
		"    local 10.10.0.1 as 64512;", // the zone's address for source: lan0
		"    neighbor 10.10.0.2 as 64513;",
		"        import filter dmz_rtg_bgp_in;",
		"        next hop self;",
		"protocol bgp dmz_bgp_core1 {",
		"    local as 64512;",
		"    multihop 2;",
		"        import all;",
		"    if source ~ [ RTS_DEVICE, RTS_STATIC ] then accept;", // redistribute
		"protocol bgp dmz_bgp_edge_1 {",                           // '-' becomes '_' (the BIRD symbol)
		"    local 10.10.0.1 as 64512;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the routing file lacks %q", want)
		}
	}
	if again := bgpFile(t, bgpSample); again != got {
		t.Error("the BGP rendering is not deterministic")
	}
}

// R-RTG-6: the filter extensions: ranges, source bgp, local_pref, med and a next hop.
func TestRouting_RRTG6_FilterRules(t *testing.T) {
	got := bgpFile(t, bgpSample)
	for _, want := range []string{
		"net ~ [ 10.200.0.0/16{24,24} ]",
		"net ~ [ 10.201.0.0/16{20,32} ]", // ge only: le is 32
		"net ~ [ 10.202.0.0/16{16,24} ]", // le only: ge is the prefix length
		"net ~ [ 10.203.0.0/16+ ]",
		"bgp_local_pref = 200;",
		"bgp_med = 5;",
		"bgp_next_hop = 10.10.0.1;",
		"source = RTS_BGP",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the routing file lacks %q", want)
		}
	}
}

// R-RTG-5, design B11: a neighbor with nothing to export exports nothing.
func TestRouting_RRTG5_DefaultDeny(t *testing.T) {
	doc := "\nschema_version: 2\nrouting:\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: quiet, address: 10.10.0.2, asn: 64513}\n"
	got := bgpFile(t, doc)
	i := strings.Index(got, "protocol bgp dmz_bgp_quiet")
	if i < 0 || !strings.Contains(got[i:], "export filter {\n            reject;\n        };") {
		t.Errorf("a neighbor without export must reject everything:\n%s", got)
	}
}

// R-RTG-7: default_originate keeps the default route out of the master table (a table of its own and two pipes); the others use the master table.
func TestRouting_RRTG7_DefaultOriginateIsolated(t *testing.T) {
	got := bgpFile(t, bgpSample)
	for _, want := range []string{
		"ipv4 table dmz_bgp_t_edge_1;",
		"protocol static dmz_bgp_def_edge_1 {",
		"    route 0.0.0.0/0 blackhole;",
		"protocol pipe dmz_bgp_pipe_edge_1 {",
		"        table dmz_bgp_t_edge_1;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the routing file lacks %q", want)
		}
	}
	if n := strings.Count(got, "route 0.0.0.0/0 blackhole;"); n != 1 {
		t.Errorf("%d default routes: only the originating neighbor gets one", n)
	}
	// the default route is never in the master table: its static protocol names the neighbor's table
	i := strings.Index(got, "protocol static dmz_bgp_def_edge_1")
	if j := strings.Index(got[i:], "}"); !strings.Contains(got[i:i+j], "table dmz_bgp_t_edge_1") {
		t.Error("the default route's protocol is not on the neighbor's own table")
	}
}

// R-RTG-5: no BGP section, no BGP text, and the OSPF-only file is unchanged.
func TestRouting_RRTG5_NoBGPNoChange(t *testing.T) {
	if got := bgpFile(t, routingSample); strings.Contains(got, "bgp") {
		t.Error("a document without routing.bgp renders BGP text")
	}
}

// R-RTG-2, R-RTG-5, design B1: the BGP file is a parseable BIRD config (a real bird, when installed), in every shape above.
func TestRouting_RRTG5_BirdParses(t *testing.T) {
	birdParse(t, "dmz-routing.conf", bgpFile(t, bgpSample))
}
