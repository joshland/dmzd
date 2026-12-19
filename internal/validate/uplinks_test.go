// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// uplinksDoc is the standalone example (WAN wan0 on 203.0.113.2/29, LAN lan0 on 10.10.0.1/24) in schema 2 with wanExtra added to wan and tail appended.
func uplinksDoc(t *testing.T, wanExtra, tail string) []string {
	t.Helper()
	base := routesBase(t)
	if wanExtra != "" {
		base = strings.Replace(base, "  gateway: 203.0.113.1\n", "  gateway: 203.0.113.1\n"+wanExtra, 1)
	}
	doc, err := config.Parse([]byte(base + "\nschema_version: 2\n" + tail))
	if err != nil {
		t.Fatal(err)
	}
	return Validate(doc)
}

func builtUplinks(t *testing.T) {
	old := UplinksBuilt
	UplinksBuilt = true
	t.Cleanup(func() { UplinksBuilt = old })
}

// TestUplinks_RMWAN1_Validation covers the `uplinks` section and the WAN's tier and check: what is accepted and every refusal of R-MWAN-1.
func TestUplinks_RMWAN1_Validation(t *testing.T) {
	builtUplinks(t)
	for _, tc := range []struct{ name, wan, tail, want string }{
		{"static uplink", "", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:03'}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n", ""},
		{"dhcp uplink, tier and check", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, tier: 1, dhcp_servers: [192.0.2.1], check: {targets: [gateway, public], interval: 500ms, down_after: 2s, up_after: 10s}}\n", ""},
		{"wan tier and check with uplinks", "  tier: 2\n  check: {targets: [9.9.9.9]}\n", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n", ""},
		{"wan tier without uplinks", "  tier: 2\n", "", "wan.tier: only in a document with uplinks"},
		{"wan check without uplinks", "  check: {}\n", "", "wan.check: only in a document with uplinks"},
		{"not a list", "", "uplinks: {name: wan1}\n", "uplinks: must be a non-empty list"},
		{"empty", "", "uplinks: []\n", "uplinks: must be a non-empty list"},
		{"name taken by the WAN", "", "uplinks:\n  - {name: wan0, match: {name: enp3s0}, address: dhcp}\n", "uplinks[0].name: 'wan0' is already the name of wan"},
		{"name taken by the LAN", "", "uplinks:\n  - {name: lan0, match: {name: enp3s0}, address: dhcp}\n", "is already the name of lan[0]"},
		{"two uplinks one name", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n  - {name: wan1, match: {name: enp4s0}, address: dhcp}\n", "uplinks[1].name: 'wan1' is already the name of uplinks[0]"},
		{"no name", "", "uplinks:\n  - {match: {name: enp3s0}, address: dhcp}\n", "uplinks[0].name: required"},
		{"the WAN's MAC", "", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:01'}, address: dhcp}\n", "is already the MAC of wan"},
		{"no match or link", "", "uplinks:\n  - {name: wan1, address: dhcp}\n", "uplinks[0].match: required"},
		{"undeclared link", "", "uplinks:\n  - {link: wan9, address: dhcp}\n", "uplinks[0].link: 'wan9' is not a declared link"},
		{"name with link", "", "links:\n  - {name: wan1, kind: ethernet, match: {mac: 'aa:bb:cc:dd:ee:09'}}\nuplinks:\n  - {name: wan1, link: wan1, address: dhcp}\n", "uplinks[0].name: not allowed with 'link'"},
		{"a declared link", "", "links:\n  - {name: wan1, kind: ethernet, match: {mac: 'aa:bb:cc:dd:ee:09'}}\nuplinks:\n  - {link: wan1, address: dhcp}\n", ""},
		{"no address", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}}\n", "uplinks[0].address: required"},
		{"static without gateway", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30}\n", "uplinks[0].gateway: required with a static address"},
		{"dhcp with gateway", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, gateway: 198.51.100.1}\n", "uplinks[0].gateway: not allowed with address 'dhcp'"},
		{"gateway outside", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30, gateway: 192.0.2.1}\n", "uplinks[0].gateway: 192.0.2.1 is outside 198.51.100.0/30"},
		{"/31", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/31, gateway: 198.51.100.3}\n", "uplinks[0].address: prefix must be /30 or larger"},
		{"overlaps the WAN", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 203.0.113.5/29, gateway: 203.0.113.1}\n", "uplinks[0].address: 203.0.113.0/29 overlaps wan"},
		{"overlaps the LAN", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 10.10.0.2/24, gateway: 10.10.0.254}\n", "overlaps lan[0] 10.10.0.0/24"},
		{"overlaps another uplink", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n  - {name: wan2, match: {name: enp4s0}, address: 198.51.100.1/24, gateway: 198.51.100.254}\n", "uplinks[1].address: 198.51.100.0/24 overlaps uplinks[0]"},
		{"dhcp_servers with static", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30, gateway: 198.51.100.1, dhcp_servers: [192.0.2.1]}\n", "uplinks[0].dhcp_servers: only with address 'dhcp'"},
		{"tier 0", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, tier: 0}\n", "uplinks[0].tier: must be an integer from 1 to 9"},
		{"bad check", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, check: {interval: 1h}}\n", "uplinks[0].check.interval: must be a duration"},
		{"unknown key", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, weight: 2}\n", "uplinks[0].weight: unknown key"},
		{"with flowtable", "", "performance: {flowtable: true}\nuplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n", "uplinks: not with performance.flowtable"},
		{"too many", "", "uplinks:\n" + strings.Repeat("  - {name: wanx, match: {name: enp3s0}, address: dhcp}\n", 15), "uplinks: at most 14 uplinks beside wan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(uplinksDoc(t, tc.wan, tc.tail), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestUplinks_RMWAN1_RefusedWithBirdAndV1 covers the refusals that need another part of the document changed: wan.mode bird and schema 1.
func TestUplinks_RMWAN1_RefusedWithBirdAndV1(t *testing.T) {
	builtUplinks(t)
	up := "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n"
	base := strings.Replace(routesBase(t), "  mode: gateway\n", "  mode: bird\n", 1)
	base = strings.Replace(base, "  gateway: 203.0.113.1\n", "", 1)
	doc, err := config.Parse([]byte(base + "bird: {router_id: 203.0.113.2, config_file: /etc/bird.conf}\nschema_version: 2\n" + up))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "uplinks: not with wan.mode bird") {
		t.Errorf("bird: got %q", got)
	}
	doc, err = config.Parse([]byte(routesBase(t) + up))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "uplinks: needs schema_version: 2") {
		t.Errorf("v1: got %q", got)
	}
}

// TestUplinks_RMWAN1_NotBuiltIsRefused: until the renderer and the selector are built, a document with uplinks is refused, never accepted and ignored.
func TestUplinks_RMWAN1_NotBuiltIsRefused(t *testing.T) {
	got := strings.Join(uplinksDoc(t, "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n"), "; ")
	if !strings.Contains(got, "uplinks: multi-WAN is not built yet") {
		t.Errorf("got %q", got)
	}
}
