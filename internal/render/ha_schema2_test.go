// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"slices"
	"strings"
	"testing"
)

// R-HA-32, Q-HA-23: the HA reference examples are schema 2 documents, so the render carries what schema 2 adds for a pair: the lease-name and overlay
// files in the owned set (R-DNS-24, R-OVL-2), the held site-to-site peer (R-HA-20) and the standby default route of a shared-WAN node (R-SW-35).
// A schema 1 render of the same documents has none of them; the golden harness pins the bytes, this test names the properties.
func TestHA_RHA32_QHA23_ExamplesRenderSchema2(t *testing.T) {
	for _, ex := range []string{"gateway-ha-6in4", "gateway-ha-vpn", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary", "gateway-bird-ha"} {
		t.Run(ex, func(t *testing.T) {
			p := renderExample(t, ex)
			for _, want := range []string{"/etc/dmz/leased.json", "/etc/systemd/network/*-dmz-wgha.netdev", "/etc/systemd/network/*-dmz-wgadm-*.netdev"} {
				if !slices.Contains(p.OwnedGlobs, want) {
					t.Errorf("%s: schema 2 owns %s, the owned set lacks it", ex, want)
				}
			}
		})
	}
	if s, _ := fileText(renderExample(t, "gateway-ha-vpn"), "/etc/dmz/vpn/s2s.json"); !strings.Contains(s, `"ha_gated": true`) {
		t.Error("gateway-ha-vpn: the site-to-site peer is not held by the MASTER (R-HA-20)")
	}
	for _, ex := range []string{"gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"} {
		if s, _ := fileText(renderExample(t, ex), "/usr/lib/dmz/ha/wan.sh"); !strings.Contains(s, "R-SW-35") {
			t.Errorf("%s: wan.sh has no standby default route (R-SW-35)", ex)
		}
	}
}
