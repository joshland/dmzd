// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"strings"
	"testing"
)

// TestConvert_RMIG23_SNATSourceBehindTheBGPZone: an outbound NAT source outside every LAN network and route is written under `remote_networks` of
// the zone that holds every enabled BGP neighbour, and the SNAT maps; a source inside one already written adds nothing; a VPN tunnel network, a
// source that overlaps a LAN without being inside it and a rule that fails for another reason add none. With the neighbours on two zones, or no
// BGP, the source is not migrated and the report says where it goes.
func TestConvert_RMIG23_SNATSourceBehindTheBGPZone(t *testing.T) {
	dropDMZ := `<neighbor uuid="n-dmz"><!--dmz-->.*?<!--/dmz-->`
	for _, tc := range []struct {
		name      string
		drop      []string
		yaml, not []string
		report    []string
	}{
		{
			name: "one zone",
			drop: []string{dropDMZ},
			yaml: []string{
				"  remote_networks:\n  - 10.170.0.0/16\n  - 10.177.5.0/24\n",
				"- from: 10.170.0.0/16\n    wan_ip: 203.0.113.2\n",
				"- from: 10.170.5.0/24\n    wan_ip: 203.0.113.2\n",
				"- from: 10.177.5.0/24\n    wan_ip: 203.0.113.2\n",
			},
			not: []string{"10.8.0.0/24\n    wan_ip", "10.190.0.0", "- 10.8.0.0/24", "- 10.20.0.0/16"},
			report: []string{
				"10.170.0.0/16 (source of outbound NAT \"pods\") is inside no LAN network or static route: written under `remote_networks` of zone `lan0`",
				"10.177.5.0/24 (source of outbound NAT \"core alias\")",
				`"vpn clients": the source 10.8.0.0/24 is a VPN tunnel network of the export (10.8.0.0/24): not migrated`,
				`"dest port": a destination port cannot be matched by SNAT`,
				`"over the lan": the source 10.20.0.0/16 overlaps 10.20.0.0/24 but is not inside it: not migrated`,
			},
		},
		{
			name:   "neighbours on two zones",
			not:    []string{"remote_networks", "10.170.0.0/16\n    wan_ip"},
			report: []string{`"pods": the source 10.170.0.0/16 is not inside a LAN network or a migrated route, and the export has no BGP neighbours on one LAN zone that would reach it: add it to ` + "`remote_networks`"},
		},
		{
			name:   "no bgp",
			drop:   []string{`<quagga>.*</quagga>`},
			not:    []string{"remote_networks"},
			report: []string{`"pods": the source 10.170.0.0/16 is not inside a LAN network or a migrated route, and the export has no BGP neighbours`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := convertFile(t, "testdata/remote-nets.xml", Options{MACs: map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02", "ix2": "02:00:00:00:00:04"}, Source: "remote-nets.xml"}, tc.drop...)
			if len(res.Report.Errors) > 0 {
				t.Fatalf("gateway.yml should validate, got %v\n%s", res.Report.Errors, res.YAML)
			}
			md := res.Report.Markdown()
			for _, w := range tc.yaml {
				if !strings.Contains(res.YAML, w) {
					t.Errorf("gateway.yml lacks %q\n%s", w, res.YAML)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(res.YAML, w) {
					t.Errorf("gateway.yml has %q\n%s", w, res.YAML)
				}
			}
			for _, w := range tc.report {
				if !strings.Contains(md, w) {
					t.Errorf("report lacks %q\n%s", w, md)
				}
			}
		})
	}
}
