// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var requiredOnline = regexp.MustCompile(`(?m)^RequiredForOnline=(\S+)$`)

// R-SW-45 (Q-NET-6, report-57). TestOnline_RSW45_EveryPlanHasALinkThatCountsForOnline: systemd-networkd-wait-online succeeds only when at least one
// managed link counts, so every example shall render one network file whose RequiredForOnline is not "no". A shared-WAN pair counts its HA link
// (degraded: the link-local address is enough) and caps the wait at 10 s; a VIP pair and a single box keep their WAN and get no drop-in.
func TestOnline_RSW45_EveryPlanHasALinkThatCountsForOnline(t *testing.T) {
	const dropin = "/etc/systemd/system/systemd-networkd-wait-online.service.d/dmz-online.conf"
	tests := []struct {
		example string
		shared  bool
	}{
		{"gateway-ha-shared-wan", true},
		{"gateway-ha-shared-wan-lab", true},
		{"gateway-ha-shared-wan-secondary", true},
		{"gateway-ha-vpn", false},
		{"gateway-ha-6in4", false},
		{"gateway-bird-ha", false},
		{"gateway-standalone", false},
		{"gateway-multi-lan", false},
		{"gateway-vlan", false},
	}
	for _, tc := range tests {
		p := renderExample(t, tc.example)
		counted := []string{}
		for _, f := range p.Files {
			if !strings.HasPrefix(f.Path, networkDir+"/") || !strings.HasSuffix(f.Path, ".network") {
				continue
			}
			for _, m := range requiredOnline.FindAllStringSubmatch(f.Content, -1) {
				if m[1] != "no" {
					counted = append(counted, f.Path+"="+m[1])
				}
			}
		}
		if len(counted) == 0 {
			t.Errorf("%s: no network file counts for network-online: wait-online can only time out (report-57)", tc.example)
		}
		ha, _ := fileText(p, networkDir+"/10-dmz-ha.network")
		text, ok := fileText(p, dropin)
		if tc.shared {
			if !strings.Contains(ha, "\n[Link]\nRequiredForOnline=degraded\n") {
				t.Errorf("%s: the HA link does not count for online:\n%s", tc.example, ha)
			}
			if !ok || !strings.Contains(text, "\n[Service]\nExecStart=\nExecStart=/usr/lib/systemd/systemd-networkd-wait-online --timeout=10\n") {
				t.Errorf("%s: no 10 s cap on wait-online:\n%s", tc.example, text)
			}
			if f := p.File(dropin); f == nil || !slices.Equal(f.Notify, []string{"daemon-reload"}) {
				t.Errorf("%s: the drop-in must notify daemon-reload only (it takes effect at the next boot)", tc.example)
			}
		} else {
			if ok {
				t.Errorf("%s: a pair or box whose WAN counts must not cap wait-online", tc.example)
			}
			if ha != "" && !strings.Contains(ha, "\n[Link]\nRequiredForOnline=no\n") {
				t.Errorf("%s: the HA link of a pair with a counted WAN changed:\n%s", tc.example, ha)
			}
		}
		if !slices.Contains(p.AllOwned(), dropin) {
			t.Errorf("%s: the drop-in is not owned, so a document that stops sharing its WAN would keep the cap", tc.example)
		}
	}
}
