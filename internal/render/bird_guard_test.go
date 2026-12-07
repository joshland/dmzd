// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// guardSample: three neighbors on the standalone example (LAN 10.10.0.0/24, WAN 203.0.113.x is not used): a plain one, one that may announce the default route with a
// lower limit, and one with a filter that declares it re-exports BGP routes.
const guardSample = `
schema_version: 2
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: plain, address: 10.10.0.2, asn: 64513, redistribute: [connected]}
      - {name: isp, address: 10.10.0.3, asn: 64514, allow_default: true, max_prefixes: 50, export: out-nobgp}
      - {name: transit, address: 10.10.0.4, asn: 64515, export: out-bgp}
  filters:
    - name: out-nobgp
      default: accept
      rules:
        - {match: 10.10.0.0/24, action: accept}
    - name: out-bgp
      rules:
        - {source: bgp, action: accept}
`

// section is the text of one protocol block of the routing file.
func guardProto(t *testing.T, file, name string) string {
	t.Helper()
	i := strings.Index(file, "protocol bgp dmzbgp_"+name+" {")
	if i < 0 {
		t.Fatalf("no protocol %s", name)
	}
	rest := file[i:]
	if j := strings.Index(rest, "\n}\n"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// R-RTG-12: with no import filter a neighbor still gets the guards: no default route, no martian, no network of this box; allow_default drops only the first.
func TestBGPGuard_RRTG12_DefaultImportRefusesDefaultMartianOwn(t *testing.T) {
	f := bgpFile(t, guardSample)
	for _, want := range []string{
		"define DMZ_RTG_MARTIANS = [ 0.0.0.0/8+, 127.0.0.0/8+, 169.254.0.0/16+,",
		"224.0.0.0/3+ ];",
		"define DMZ_RTG_OWN = [ 10.10.0.0/24+,", // the box's LAN, and every longer prefix inside it
	} {
		if !strings.Contains(f, want) {
			t.Errorf("the routing file lacks %q", want)
		}
	}
	plain := guardProto(t, f, "plain")
	for _, want := range []string{"if net = 0.0.0.0/0 then reject;", "if net ~ DMZ_RTG_MARTIANS then reject;", "if net ~ DMZ_RTG_OWN then reject;"} {
		if !strings.Contains(plain, want) {
			t.Errorf("a neighbor without an import filter lacks %q:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "import all") {
		t.Error("a neighbor without an import filter still imports everything")
	}
	isp := guardProto(t, f, "isp")
	if strings.Contains(isp, "net = 0.0.0.0/0") {
		t.Errorf("allow_default keeps the default-route reject:\n%s", isp)
	}
	if !strings.Contains(isp, "DMZ_RTG_MARTIANS") || !strings.Contains(isp, "DMZ_RTG_OWN") {
		t.Errorf("allow_default must keep the martian and own-network guards:\n%s", isp)
	}
}

// R-RTG-13: every neighbor has a limit of accepted prefixes, 1000 unless max_prefixes says otherwise, and the session restarts past it.
func TestBGPGuard_RRTG13_MaxPrefixes(t *testing.T) {
	f := bgpFile(t, guardSample)
	if p := guardProto(t, f, "plain"); !strings.Contains(p, "import limit 1000 action restart;") {
		t.Errorf("default limit missing:\n%s", p)
	}
	if p := guardProto(t, f, "isp"); !strings.Contains(p, "import limit 50 action restart;") {
		t.Errorf("max_prefixes 50 not rendered:\n%s", p)
	}
}

// R-RTG-14: an export filter that does not accept `source: bgp` never passes a BGP-learned route to a neighbor (so one neighbor's routes do not reach another), even when
// its default is accept; a filter that declares it does not get the guard; redistribute exports only connected and static routes.
func TestBGPGuard_RRTG14_NoReexportUnlessDeclared(t *testing.T) {
	f := bgpFile(t, guardSample)
	guard := "if source = RTS_BGP then reject;"
	if p := guardProto(t, f, "isp"); !strings.Contains(p, guard) {
		t.Errorf("an export filter with default accept lacks the re-export guard:\n%s", p)
	}
	if p := guardProto(t, f, "transit"); strings.Contains(p, guard) {
		t.Errorf("a filter that accepts source bgp must not be guarded:\n%s", p)
	}
	if p := guardProto(t, f, "plain"); strings.Contains(p, "RTS_BGP") || !strings.Contains(p, "if source ~ [ RTS_DEVICE ] then accept;") {
		t.Errorf("redistribute: [connected] must export connected routes only:\n%s", p)
	}
}

// R-RTG-12, R-RTG-13, R-RTG-14: the guarded file is a config a real bird parses.
func TestBGPGuard_RRTG12_BirdParses(t *testing.T) {
	birdParse(t, "dmz-routing.conf", bgpFile(t, guardSample))
}

// R-BGP-11, R-BGP-12, R-BGP-13: a VPN site import refuses martians and this box's own networks BEFORE it looks at the declared prefixes (a broad remote prefix such
// as 10.0.0.0/8 must not let the peer announce this box's LAN back), has the limit of accepted prefixes, and is a config a real bird parses.
func TestBGPGuard_RBGP11_VPNIncludeGuards(t *testing.T) {
	p := rqPlan(t, "gateway-ha-vpn", "")
	f := rqFile(t, p, "/etc/bird/dmz-vpn.conf")
	rqOrder(t, "include", f,
		"define DMZ_VPN_MARTIANS = [ 0.0.0.0/8+,",
		"define DMZ_VPN_OWN = [ 10.10.0.0/24+, 10.10.1.0/24+",
		"filter dmz_in_branch1 {\n    if net ~ DMZ_VPN_MARTIANS then reject;\n    if net ~ DMZ_VPN_OWN then reject;\n    if net ~ [ 192.168.50.0/24+ ] then accept;",
		"import limit 1000 action restart;")
	if strings.Contains(f, "net = 0.0.0.0/0") {
		t.Error("a site peer's default route is declared by remote_prefixes, not by an extra reject")
	}
	birdParse(t, "dmz-vpn.conf", f)
}

// R-BGP-13: a site peer's `bgp_max_prefixes` is the limit of its session; without it the limit is 1000. R-BGP-14: the export of every site peer is the same LAN-only filter, so a
// route learned from one site is never announced to another (no transit between sites).
func TestBGPGuard_RBGP13_PeerLimitAndNoTransit(t *testing.T) {
	p := rqPlanEdit(t, "gateway-ha-vpn", func(s string) string {
		return strings.Replace(s, "bgp_asn: 65010", "bgp_asn: 65010\n            bgp_max_prefixes: 200", 1)
	})
	f := rqFile(t, p, "/etc/bird/dmz-vpn.conf")
	if !strings.Contains(f, "import limit 200 action restart;") || strings.Contains(f, "import limit 1000") {
		t.Errorf("bgp_max_prefixes: 200 not rendered:\n%s", f)
	}
	if n := strings.Count(f, "export filter dmz_out_lan;"); n != strings.Count(f, "protocol bgp ") || strings.Contains(f, "RTS_BGP") {
		t.Errorf("every site export must be dmz_out_lan (the LAN networks) and nothing learned:\n%s", f)
	}
}
