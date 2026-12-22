// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"slices"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// vpnZoneDoc is the VPN policy example in schema 2 with fw added under firewall:.
func vpnZoneDoc(t *testing.T, fw string) (string, []string) {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", "firewall:\n"+fw, 1) + "schema_version: 2\n"
	parsed, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return doc, validate.Validate(parsed)
}

// TestFirewall_RFW61_VPNZone: a VPN namespace is a zone a rule names by its namespace name (R-FW-61). As its interface the rule renders on the
// namespace's link vh-<ns>, in the forward chain before the VPN jumps (the zone's presets) and in the input chain before the presets, behind a drop
// of every source outside the zone's networks; as from/to it is the zone's networks. The list of the zone shows its policy as preset rows. A
// tunnel's or a link's name is not a name a rule takes, and nothing changes for a document without rules naming a VPN zone.
func TestFirewall_RFW61_VPNZone(t *testing.T) {
	fw := "  rules:\n" +
		"    - {id: r-vssh, interface: remote, action: block, proto: tcp, to: lan0, ports: 22}\n" +
		"    - {id: r-tovpn, interface: lan0, action: block, proto: tcp, to: remote, ports: 3389}\n"
	doc, errs := vpnZoneDoc(t, fw)
	if len(errs) > 0 {
		t.Fatalf("refused: %v", errs)
	}
	for _, bad := range []string{"vh-remote", "roam"} {
		if _, errs := vpnZoneDoc(t, "  rules:\n    - {interface: "+bad+", action: block}\n"); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "not an interface a rule may name") {
			t.Errorf("interface %s: %v", bad, errs)
		}
	}
	nft := string(renderDoc(t, doc)["etc__dmz__nftables.nft"])
	chain := func(name string) []string {
		i := strings.Index(nft, "    chain "+name+" {\n")
		j := strings.Index(nft[i:], "\n    }\n")
		var out []string
		for _, l := range strings.Split(nft[i:i+j], "\n")[1:] {
			out = append(out, strings.TrimSpace(l))
		}
		return out
	}
	spoof4 := `iifname "vh-remote" ip saddr != { 10.99.0.0/24, 172.31.2.0/30, 192.168.60.0/24 } jump drop_log comment "vpn zone remote: only its own sources (R-FW-61)"`
	vssh := `iifname "vh-remote" ip daddr { 10.20.0.0/24 } meta l4proto tcp th dport { 22 } counter name rule_r_vssh drop comment "rule r-vssh"`
	fwd := chain("forward")
	is, ir, ij := slices.Index(fwd, spoof4), slices.Index(fwd, vssh), slices.IndexFunc(fwd, func(l string) bool { return strings.Contains(l, `comment "vpn roam policy"`) })
	if is < 0 || ir < 0 || ij < 0 || !(is < ir && ir < ij) {
		t.Errorf("forward: anti-spoof %d, the rule %d, the first VPN jump %d (want in that order)\n%s", is, ir, ij, strings.Join(fwd, "\n"))
	}
	tovpn := slices.IndexFunc(fwd, func(l string) bool {
		return strings.HasPrefix(l, `iifname "lan0" ip daddr { 10.99.0.0/24, 172.31.2.0/30, 192.168.60.0/24 }`) && strings.Contains(l, "rule_r_tovpn drop")
	})
	if inb := slices.IndexFunc(fwd, func(l string) bool { return strings.Contains(l, `comment "lan -> vpn roam"`) }); tovpn < 0 || tovpn > inb {
		t.Errorf("forward: the lan rule to the zone at %d, the lan -> vpn jump at %d", tovpn, inb)
	}
	in := chain("input")
	if a, b := slices.Index(in, spoof4), slices.Index(in, vssh); a < 0 || b < a {
		t.Errorf("input: anti-spoof %d, the rule %d\n%s", a, b, strings.Join(in, "\n"))
	}
	nftCheck(t, []byte(nft))

	parsed, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(parsed)
	if err != nil {
		t.Fatal(err)
	}
	var vl *model.IfaceList
	for _, l := range m.RuleLists() {
		if l.Iface == "remote" {
			vl = &l
		}
	}
	if vl == nil || vl.Kind != "vpn" || vl.Zone != "remote" {
		t.Fatalf("no vpn list for remote: %+v", vl)
	}
	var origins []string
	for _, r := range vl.Rows {
		origins = append(origins, r.Origin)
	}
	all := strings.Join(origins, "\n")
	for _, want := range []string{"fixed: only the zone's sources", "rule r-vssh", "preset policy roam: deny 10.20.0.5/32", "preset policy roam: default allow", "preset policy sites", "default (drop_log)"} {
		if !strings.Contains(all, want) {
			t.Errorf("the remote list lacks %q:\n%s", want, all)
		}
	}
	if slices.Index(origins, "rule r-vssh") > slices.IndexFunc(origins, func(o string) bool { return strings.HasPrefix(o, "preset policy") }) {
		t.Errorf("the rule does not come before the policy:\n%s", all)
	}

	plain, errs := vpnZoneDoc(t, "")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if strings.Contains(string(renderDoc(t, plain)["etc__dmz__nftables.nft"]), "vpn zone") {
		t.Error("the anti-spoof drop is rendered without a rule naming the zone")
	}
}
