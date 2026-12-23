// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"strings"
	"testing"
)

// R-MIG-6, report-172: OPNsense's Source NAT list (OPNsense/Firewall/Filter/snatrules) is migrated, first and in its sequence order, and a
// port translated to itself is static ports (the WireGuard endpoint of the field export), a different one unmapped; report-173: a
// second rule with the same match is written once (same address) or left out with a review row (another address), so the file validates.
func TestConvert_RMIG6_SourceNATListAndDuplicates(t *testing.T) {
	res := convertFile(t, "testdata/snat-mvc.xml", Options{MACs: map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02", "ha0": "02:00:00:00:00:03"}, Source: "snat-mvc.xml"})
	if len(res.Report.Errors) > 0 {
		t.Errorf("the converted file does not validate: %v", res.Report.Errors)
	}
	y := res.YAML
	printer := strings.Index(y, "- from: 10.20.0.50\n    wan_ip: 203.0.113.4\n")
	lan := strings.Index(y, "- from: 10.20.0.0/24\n    wan_ip: 203.0.113.3\n")
	if printer < 0 || lan < 0 || printer > lan {
		t.Errorf("the Source NAT rules are not written in sequence order (printer %d, lan %d):\n%s", printer, lan, y)
	}
	if strings.Count(y, "- from: 10.20.0.0/24\n") != 1 {
		t.Errorf("10.20.0.0/24 is written more than once:\n%s", y)
	}
	if !strings.Contains(y, "- from: 10.20.0.80\n    wan_ip: 203.0.113.4\n    static_ports: true\n    ports:\n    - 51821\n") {
		t.Errorf("a port translated to itself is not static ports:\n%s", y)
	}
	for _, not := range []string{"10.20.0.60", "10.20.0.61", "10.20.0.62", "10.20.0.70", "203.0.113.5"} {
		if strings.Contains(y, not) {
			t.Errorf("%s is in the file", not)
		}
	}
	md := res.Report.Markdown()
	for _, want := range []string{
		`"printer": 10.20.0.50 leaves as 203.0.113.4`,
		`"lan out": 10.20.0.0/24 leaves as 203.0.113.3`,
		`"no nat": a do-not-translate exception (no NAT)`,
		`"port moved": the translated port 7000 cannot be expressed`,
		`1 disabled Source NAT rule(s) in the export`,
		`"conflict": 10.20.0.0/24 would leave as 203.0.113.4, but rule "lan out" before it already sends it out as 203.0.113.3: the first rule wins`,
		`"ip alias": the target 203.0.113.5 is not an address of this WAN that dmzd shares (ha.vip)`,
		`"legacy copy" (outbound list): 10.20.0.0/24 leaves as 203.0.113.3 already (rule "lan out"): written once`,
		`the export has both outbound NAT lists: 7 Source NAT rule(s)`,
		`"wg keeps its port": 10.20.0.80 leaves as 203.0.113.4`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
}
