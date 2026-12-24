// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"strings"
	"testing"
)

// multiwanDoc is the standalone example with one uplink: wan0 (tier 1), the uplink wan1 (DHCP, tier 2 by default), the zone lan0.
func multiwanDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "schema_version: 2\nuplinks:\n  - {name: wan1, match: {mac: \"aa:bb:cc:dd:ee:03\"}, address: dhcp}\n"
}

// TestOverview_RAPI27_UplinksAreTheInternetSide (report-163): the Overview samples the WAN and each uplink, both marked as the internet side, before
// the zones, so traffic that moved to an uplink is not missing from the page.
func TestOverview_RAPI27_UplinksAreTheInternetSide(t *testing.T) {
	zones := OverviewZones(resolveDoc(t, multiwanDoc(t)))
	want := []struct {
		name, iface string
		internet    bool
	}{{"wan", "wan0", true}, {"wan1", "wan1", true}, {"lan0", "lan0", false}}
	if len(zones) != len(want) {
		t.Fatalf("zones %+v, want %+v", zones, want)
	}
	for i, w := range want {
		if z := zones[i]; z.Name != w.name || z.Iface != w.iface || z.Internet != w.internet {
			t.Errorf("zone %d: %+v, want %+v", i, z, w)
		}
	}
}

// TestInterfaces_RAPI29_UplinkAndZoneRoles (report-164): GET /v1/interfaces names an uplink's NIC with its tier, and a LAN zone's as a zone
// (Q-WEB-20 point 1), so the Node tab does not show the second ISP's NIC as unused.
func TestInterfaces_RAPI29_UplinkAndZoneRoles(t *testing.T) {
	r := interfaceRoles(resolveDoc(t, multiwanDoc(t)))
	for _, tc := range []struct{ iface, role string }{{"wan0", "WAN"}, {"wan1", "uplink, tier 2"}, {"lan0", "zone lan0"}} {
		if r[tc.iface] != tc.role {
			t.Errorf("%s: role %q, want %q", tc.iface, r[tc.iface], tc.role)
		}
	}
}

// TestInterfaces_RAPI29_SharedWanUnderlay: on a shared-WAN pair the physical underlay (wan0p, R-CFG-38) is the WAN underlay, not "not used".
func TestInterfaces_RAPI29_SharedWanUnderlay(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-ha-shared-wan.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := resolveDoc(t, string(b))
	r := interfaceRoles(m)
	if u := m.Ha.Shared.Underlay; u == "" || r[u] != "WAN underlay" || r[m.Wan.Name] != "WAN" {
		t.Errorf("underlay %q role %q, WAN %q role %q", u, r[u], m.Wan.Name, r[m.Wan.Name])
	}
}

// TestFwRules_RFW57_ListsPerInterface: GET /v1/firewall/rules also answers each interface's list as `dmzctl fw rules` shows it: the fixed rows,
// the user rules with their ids in document order, the presets, the default; so the page's per-interface view needs nothing of its own.
func TestFwRules_RFW57_ListsPerInterface(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", `firewall:
  rules:
    - {id: r-a, interface: lan0, action: block, proto: tcp, to: any, ports: 25}
    - {id: r-b, interface: lan0, action: pass, to: self, enabled: false}
`, 1) + "schema_version: 2\n"
	if err := os.WriteFile(cfg, []byte(doc), 0o640); err != nil {
		t.Fatal(err)
	}
	v, err := s.FwList()
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Lists) < 2 || v.Lists[0].Kind != "wan" {
		t.Fatalf("lists: %+v", v.Lists)
	}
	var lan []string
	for _, l := range v.Lists {
		if l.Iface != "lan0" {
			continue
		}
		if l.Kind != "zone" {
			t.Errorf("lan0 kind %q", l.Kind)
		}
		for _, r := range l.Rows {
			switch {
			case strings.HasPrefix(r.Origin, "fixed"):
				lan = append(lan, "fixed")
			case r.ID != "":
				lan = append(lan, r.ID)
			case strings.HasPrefix(r.Origin, "preset"):
				lan = append(lan, "preset")
			default:
				lan = append(lan, r.Origin)
			}
		}
	}
	got := strings.Join(lan, " ")
	if !strings.HasPrefix(got, "fixed") || !strings.Contains(got, "r-a r-b preset") {
		t.Errorf("lan0 rows: %s; want the fixed rows, r-a, r-b, then the presets", got)
	}
}

// TestFwRules_RFW57_ZoneNamed (Q-WEB-20 point 1): a zone's list carries the zone's name beside its interface, so the page names the zone (office)
// and not only the NIC (v20); the WAN's list has none.
func TestFwRules_RFW57_ZoneNamed(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-multi-lan.yml")
	if err != nil {
		t.Fatal(err)
	}
	lists := resolveDoc(t, string(b)).RuleLists()
	got := map[string]string{}
	for _, l := range lists {
		got[l.Iface] = l.Kind + ":" + l.Zone
	}
	for iface, want := range map[string]string{"wan0": "wan:", "v20": "zone:office", "v30": "zone:guest"} {
		if got[iface] != want {
			t.Errorf("%s: %q, want %q (all %v)", iface, got[iface], want, got)
		}
	}
}
