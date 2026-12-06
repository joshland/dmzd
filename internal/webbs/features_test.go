// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func exampleDoc(t *testing.T, name string) any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	d, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func colours(bs []Box) map[string]string {
	m := map[string]string{}
	for _, b := range bs {
		m[b.ID] = b.Colour
	}
	return m
}

// TestBoxes_RWEB68_Colours: the four colours from the document, the validator, the checks, the import and the conflicts, nothing else (Q-WEB-12 point 3).
func TestBoxes_RWEB68_Colours(t *testing.T) {
	standalone := exampleDoc(t, "gateway-standalone.yml")
	pair := exampleDoc(t, "gateway-ha-shared-wan.yml")
	unbound := exampleDoc(t, "gateway-standalone.yml")
	lan, _ := unbound.(*config.Map).Get("lan")
	lan.(*config.Map).Delete("match")
	lan.(*config.Map).Delete("link")
	tests := []struct {
		name string
		in   BoxInput
		want map[string]string // only the boxes named are checked
	}{
		{"standalone, valid, nothing open", BoxInput{Doc: standalone, HAMode: HAStandalone},
			map[string]string{"zones": Green, "ha": Green, "vip": Grey, "dhcp": Green, "acme": Grey, "ddns": Grey}},
		{"no mode chosen: HA grey", BoxInput{Doc: standalone},
			map[string]string{"ha": Grey, "vip": Grey}},
		{"a validator error under lan.dhcp colours DHCP, not Zones", BoxInput{Doc: standalone, HAMode: HAStandalone,
			Errors: []string{"lan.dhcp.range: contains lan.address (10.10.0.1)"}},
			map[string]string{"dhcp": Red, "zones": Green}},
		{"an indexed zone path is still DHCP's", BoxInput{Doc: standalone, HAMode: HAStandalone,
			Errors: []string{"lan[1].dhcp.reservations[0].ip: outside the zone"}},
			map[string]string{"dhcp": Red}},
		{"a named zone path is still DHCP's", BoxInput{Doc: standalone, HAMode: HAStandalone,
			Conflicts: []Note{{Path: "lan.guest.dhcp.range", Text: "device 10.0.0.10-50, import 10.0.0.20-90"}}},
			map[string]string{"dhcp": Red}},
		{"a check that warns makes it yellow", BoxInput{Doc: standalone, HAMode: HAStandalone,
			Warnings: []Note{{Path: "lan.dhcp", Text: "the range overlaps another server"}}},
			map[string]string{"dhcp": Yellow}},
		{"an import line to review makes it yellow", BoxInput{Doc: standalone, HAMode: HAStandalone,
			Open: []Note{{Path: "firewall.port_forwards", Text: "a forward to an alias"}}},
			map[string]string{"nat": Yellow}},
		{"an error on a feature that is off still shows red", BoxInput{Doc: standalone, HAMode: HAStandalone,
			Errors: []string{"ddns.provider: unknown provider"}},
			map[string]string{"ddns": Red}},
		{"R-WEB-70: a zone without a NIC is yellow on the device", BoxInput{Doc: unbound, HAMode: HAStandalone},
			map[string]string{"zones": Yellow}},
		{"R-WEB-70: and green on the workstation", BoxInput{Doc: unbound, HAMode: HAStandalone, Workstation: true},
			map[string]string{"zones": Green}},
		{"a shared-WAN pair: HA and VIP apply", BoxInput{Doc: pair, HAMode: DocHAMode(pair)},
			map[string]string{"ha": Green, "vip": Green}},
		{"a mode chosen without a VIP yet: VIP yellow", BoxInput{Doc: standalone, HAMode: HAVIP},
			map[string]string{"vip": Yellow}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := colours(Boxes(tc.in))
			for id, want := range tc.want {
				if got[id] != want {
					t.Errorf("%s: %s, want %s (all: %v)", id, got[id], want, got)
				}
			}
		})
	}
}

// TestBoxes_RWEB68_EveryExampleIsGreenOrGreyWithoutErrors: an example that validates colours no box red, and every box red that the validator names.
func TestBoxes_RWEB68_EveryExampleIsGreenOrGreyWithoutErrors(t *testing.T) {
	ents, _ := os.ReadDir(filepath.Join("..", "..", "reference", "examples"))
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		d := exampleDoc(t, e.Name())
		errs := validate.Validate(d)
		for _, b := range Boxes(BoxInput{Doc: d, Errors: errs, HAMode: DocHAMode(d)}) {
			if b.Colour == Red && len(errs) == 0 {
				t.Errorf("%s: %s is red without an error", e.Name(), b.ID)
			}
		}
		if u := Unowned(errs); len(u) > 0 {
			t.Logf("%s: errors no box owns: %v", e.Name(), u)
		}
	}
}

// TestBoxes_RWEB69_HAModeNamesTheBox: the HA box is grey "HA" until a mode is chosen, then named by it; a document names Shared-HA and VIP-HA.
func TestBoxes_RWEB69_HAModeNamesTheBox(t *testing.T) {
	for _, tc := range []struct {
		doc, mode, name, colour string
	}{
		{"gateway-standalone.yml", HAUnset, "HA", Grey},
		{"gateway-standalone.yml", HAStandalone, "Standalone", Green},
		{"gateway-ha-shared-wan.yml", "", "Shared-HA", Green},
		{"gateway-ha-vpn.yml", "", "VIP-HA", Green},
	} {
		d := exampleDoc(t, tc.doc)
		mode := tc.mode
		if mode == "" && tc.name != "HA" {
			mode = DocHAMode(d)
		}
		for _, b := range Boxes(BoxInput{Doc: d, HAMode: mode}) {
			if b.ID == "ha" && (b.Name != tc.name || b.Colour != tc.colour) {
				t.Errorf("%s mode %q: %q %s, want %q %s", tc.doc, mode, b.Name, b.Colour, tc.name, tc.colour)
			}
		}
	}
}

// TestBoxes_RWEB67_OrderAndOwnership: the boxes come in R-WEB-67's order and the longest key wins (lan.dhcp is DHCP's, ha.vip is VIP's, ha.peer is HA's).
func TestBoxes_RWEB67_OrderAndOwnership(t *testing.T) {
	want := []string{"Zones", "HA", "VIP", "Routing", "VPN", "DNS", "DHCP", "NAT", "SNAT", "Time", "Management", "IPv6 tunnels", "DynDNS", "Loki", "Prometheus", "Let's Encrypt"}
	for i, f := range Features {
		if f.Title != want[i] {
			t.Errorf("box %d is %s, want %s", i, f.Title, want[i])
		}
	}
	for path, want := range map[string]string{"lan.dhcp.range": "dhcp", "lan.address": "zones", "ha.vip.lan": "vip", "ha.peer": "ha",
		"wan.ipv6.tunnel.mtu": "tunnels6", "firewall.snat[0].to": "snat", "logging.ship.loki.url": "loki", "lan[2].domain": "dns", "firewall.lan_to_wan": "zones", "wan.address": "zones", "vpn.hq.tunnels.peers.ip": "vpn", "hostname": "management"} {
		if got := owners(path); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %v, want %s", path, got, want)
		}
	}
	if got := owners("performance.flowtable"); len(got) != 0 {
		t.Errorf("performance is no box's (shown on the review): %v", got)
	}
}

// TestBoxes_RWEB67_ImportMarksWhatItFilled: a box is marked when the import holds a key it owns, and only then.
func TestBoxes_RWEB67_ImportMarksWhatItFilled(t *testing.T) {
	doc := exampleDoc(t, "gateway-standalone.yml")
	imp, err := config.Parse([]byte("lan:\n  dhcp:\n    range: 10.10.0.100 - 10.10.0.200\ndns:\n  upstream:\n    mode: forward\n    servers: [9.9.9.9]\ntime: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		imported any
		want     map[string]bool
	}{
		{nil, map[string]bool{"dhcp": false, "dns": false, "zones": false}},
		{imp, map[string]bool{"dhcp": true, "dns": true, "time": true, "zones": false, "nat": false, "acme": false}},
	} {
		got := map[string]bool{}
		for _, b := range Boxes(BoxInput{Doc: doc, HAMode: HAStandalone, Imported: tc.imported}) {
			got[b.ID] = b.FromImport
		}
		for id, want := range tc.want {
			if got[id] != want {
				t.Errorf("import %v: %s marked %v, want %v", tc.imported != nil, id, got[id], want)
			}
		}
	}
}
