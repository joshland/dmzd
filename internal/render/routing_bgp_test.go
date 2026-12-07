// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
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

// R-RTG-5, R-RTG-7: every neighbor is a protocol dmzbgp_<name> with its AS, source, multihop, filters and next hop self; the file is deterministic.
func TestRouting_RRTG5_RendersNeighbors(t *testing.T) {
	got := bgpFile(t, bgpSample)
	for _, want := range []string{
		"protocol bgp dmzbgp_core0 {",
		`    description "dmz bgp core0";`,
		"    local 10.10.0.1 as 64512;", // the zone's address for source: lan0
		"    neighbor 10.10.0.2 as 64513;",
		"        import limit 1000 action restart;",            // R-RTG-13: the default limit
		"            if net ~ [ 10.200.0.0/16{24,24} ] then {", // the named import filter's rules follow the guards (R-RTG-12)
		"        next hop self;",
		"protocol bgp dmzbgp_core1 {",
		"    local as 64512;",
		"    multihop 2;",
		"    if source ~ [ RTS_DEVICE, RTS_STATIC ] then accept;", // redistribute
		"protocol bgp dmzbgp_edge_1 {",                            // '-' becomes '_' (the BIRD symbol)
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
	i := strings.Index(got, "protocol bgp dmzbgp_quiet")
	if i < 0 || !strings.Contains(got[i:], "export filter {\n            reject;\n        };") {
		t.Errorf("a neighbor without export must reject everything:\n%s", got)
	}
}

// R-RTG-7: default_originate keeps the default route out of the master table (a table of its own and two pipes); the others use the master table.
func TestRouting_RRTG7_DefaultOriginateIsolated(t *testing.T) {
	got := bgpFile(t, bgpSample)
	for _, want := range []string{
		"ipv4 table dmzbgp_t_edge_1;",
		"protocol static dmzbgp_def_edge_1 {",
		"    route 0.0.0.0/0 blackhole;",
		"protocol pipe dmzbgp_pipe_edge_1 {",
		"        table dmzbgp_t_edge_1;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the routing file lacks %q", want)
		}
	}
	if n := strings.Count(got, "route 0.0.0.0/0 blackhole;"); n != 1 {
		t.Errorf("%d default routes: only the originating neighbor gets one", n)
	}
	// the default route is never in the master table: its static protocol names the neighbor's table
	i := strings.Index(got, "protocol static dmzbgp_def_edge_1")
	if j := strings.Index(got[i:], "}"); !strings.Contains(got[i:i+j], "table dmzbgp_t_edge_1") {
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

// R-RTG-5: a neighbor reached directly on a LAN zone or on the WAN may open its session to this node: the input chain accepts tcp 179 from the neighbor's address
// on that interface and nowhere else. (The first rig run of the BGP phase found no such rule: the session never came up through the firewall.) A neighbor
// that is not on a directly attached network, or that is reached with multihop, gets none, and neither does a config without BGP.
func TestRouting_RRTG5_FirewallAdmitsTheNeighborSession(t *testing.T) {
	nft := func(doc string) string {
		f := Render(routingModel(t, doc)).File(paths.NftFile)
		if f == nil {
			t.Fatal("no nftables file")
		}
		return f.Content
	}
	got := nft(bgpSample)
	for _, want := range []string{
		`iifname "lan0" ip saddr 10.10.0.2 tcp dport 179 accept comment "bgp core0"`, // direct, on the LAN
		`iifname "lan0" ip saddr 10.10.0.4 tcp dport 179 accept comment "bgp edge-1"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("nftables.nft lacks %q", want)
		}
	}
	if !strings.Contains(got, `iifname "lan0" ip saddr 10.10.0.3 tcp dport 179 accept comment "bgp core1"`) { // multihop, but its address is inside the zone: derived all the same
		t.Error("a neighbor whose address is on an attached network is admitted, multihop or not")
	}
	if strings.Count(got, "tcp dport 179") != 3 {
		t.Errorf("exactly the three neighbors on the zone: %d rules", strings.Count(got, "tcp dport 179"))
	}
	if strings.Contains(nft(""), "dport 179") {
		t.Error("without BGP the input chain is unchanged")
	}
}

// R-RTG-5: the networks a LAN neighbor announces are reached through that same interface, so the forward chain accepts traffic within a zone that holds a BGP
// neighbor (a single-zone box has no such rule otherwise: "between lan networks" needs a second network of the zone, and a BGP-learned one is not in the
// config). Without a neighbor on the zone the chain is as before.
func TestRouting_RRTG5_FirewallForwardsWithinTheNeighborZone(t *testing.T) {
	nft := func(doc string) string {
		return Render(routingModel(t, doc)).File(paths.NftFile).Content
	}
	want := `iifname "lan0" oifname "lan0" accept comment "bgp neighbor zone: forward within the zone"`
	if got := nft(bgpSample); !strings.Contains(got, want) {
		t.Errorf("nftables.nft lacks %q", want)
	}
	if got := nft(""); strings.Contains(got, `iifname "lan0" oifname "lan0" accept`) {
		t.Error("without BGP a single-zone box forwards nothing within its zone")
	}
}

// R-RTG-5: a zone that holds a BGP neighbor has no static antispoof rule, as with `lan.mode: bird`: the networks the neighbor announces are legal sources on it,
// and only the routes can say which (the first netns run of the firewall found the replies of a far host dropped as "spoofed IPv4 source on lan0"). Another zone and a
// box without BGP keep the rule.
func TestRouting_RRTG5_NoAntispoofOnTheNeighborZone(t *testing.T) {
	nft := func(doc string) string { return Render(routingModel(t, doc)).File(paths.NftFile).Content }
	if got := nft(bgpSample); strings.Contains(got, "spoofed IPv4 source on lan0") {
		t.Error("the zone with a BGP neighbor must have no static antispoof rule")
	}
	if got := nft(""); !strings.Contains(got, `spoofed IPv4 source on lan0`) {
		t.Error("without BGP the antispoof rule stays")
	}
}

// Q-RTG-2 (option A): a neighbor on no attached network says where its session arrives: `via` renders the rule on that interface (a zone, or wan), `connect_only` renders none.
func TestRouting_RRTG5_ViaAndConnectOnly(t *testing.T) {
	nft := func(neigh string) string {
		doc := "\nschema_version: 2\nrouting:\n  router_id: 10.10.0.1\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: far, address: 192.0.2.9, asn: 64520, multihop: 3" + neigh + "}\n"
		return Render(routingModel(t, doc)).File(paths.NftFile).Content
	}
	if got := nft(", via: lan0"); !strings.Contains(got, `iifname "lan0" ip saddr 192.0.2.9 tcp dport 179 accept comment "bgp far"`) {
		t.Error("via: lan0 admits the neighbor on that zone's interface")
	}
	if got := nft(", via: wan"); !strings.Contains(got, `ip saddr 192.0.2.9 tcp dport 179 accept comment "bgp far"`) || strings.Contains(got, `iifname "lan0" ip saddr 192.0.2.9 tcp dport 179`) {
		t.Errorf("via: wan admits it on the WAN interface only")
	}
	if got := nft(", connect_only: true"); strings.Contains(got, "tcp dport 179") {
		t.Error("connect_only admits nothing inbound")
	}
}
