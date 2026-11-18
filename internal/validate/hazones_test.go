// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// hazDoc is the HA-with-two-zones case of the golden errors (zones lan0 10.10.0.0/24 and lan5 10.11.0.0/24, ha.vip.lan 10.10.0.254/24) with ha.vip.zones as given
// (a YAML block under ha.vip; "" for none) and schema_version 2 when v2.
func hazDoc(t *testing.T, v2 bool, zones string) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/golden_errors/multi-ha.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	old := "  vip: {lan: 10.10.0.254/24, wan: 203.0.113.10/24}\n"
	if !strings.Contains(s, old) {
		t.Fatal("the golden case changed")
	}
	vip := "  vip:\n    lan: 10.10.0.254/24\n    wan: 203.0.113.10/24\n"
	if zones != "" {
		vip += "    zones:\n" + zones
	}
	s = strings.Replace(s, old, vip, 1)
	if v2 {
		s = "schema_version: 2\n" + strings.Replace(s, "  auth_pass_file: /etc/dmz/ha/vrrp.secret\n", "  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n", 1)
	}
	return s
}

func hazErrs(t *testing.T, text string) string {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(Validate(doc), "\n")
}

// R-VAL-444, R-HA-19 (Q-HA-30). TestHAZones_RVAL444_Section: what ha.vip.zones may hold and the error each mistake gets.
func TestHAZones_RVAL444_Section(t *testing.T) {
	cases := []struct {
		name  string
		v2    bool
		zones string
		want  string // "" = valid
	}{
		{"one VIP for the second zone", true, "      lan5: [10.11.0.254/24]\n", ""},
		{"several VIPs in a zone", true, "      lan5: [10.11.0.254/24, 10.11.0.253/24]\n", ""},
		{"a zone with no entry is still refused", true, "", "several LAN zones with HA are not supported yet"},
		{"needs schema 2", false, "      lan5: [10.11.0.254/24]\n", "ha.vip.zones: needs schema_version: 2"},
		{"not a mapping", true, "      - lan5\n", "ha.vip.zones: must be a mapping"},
		{"no such zone", true, "      lan5: [10.11.0.254/24]\n      nope: [10.12.0.254/24]\n", "ha.vip.zones.nope: no such zone"},
		{"the first zone has ha.vip.lan", true, "      lan5: [10.11.0.254/24]\n      lan0: [10.10.0.253/24]\n", "ha.vip.zones.lan0: the first zone"},
		{"an empty list", true, "      lan5: []\n", "ha.vip.zones.lan5: needs at least one VIP"},
		{"a string, not a list", true, "      lan5: 10.11.0.254/24\n", "ha.vip.zones.lan5: must be a list"},
		{"not a CIDR", true, "      lan5: [10.11.0.254]\n", "ha.vip.zones.lan5[0]:"},
		{"outside the zone's networks", true, "      lan5: [192.0.2.5/24]\n", "ha.vip.zones.lan5[0]: 192.0.2.5/24 is not in a network of zone lan5"},
		{"the node's own address", true, "      lan5: [10.11.0.1/24]\n", "ha.vip.zones.lan5[0]: 10.11.0.1 is the node's own address in the zone"},
		{"a VIP twice", true, "      lan5: [10.11.0.254/24, 10.11.0.254/24]\n", "ha.vip.zones.lan5[1]: 10.11.0.254 is a VIP twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hazErrs(t, hazDoc(t, tc.v2, tc.zones))
			if tc.want == "" {
				if got != "" {
					t.Fatalf("a valid document was refused:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("errors:\n%s\nwant one containing %q", got, tc.want)
			}
		})
	}
}

// R-VAL-393: the golden case (HA, two zones, no ha.vip.zones, schema 1) keeps its exact refusal.
func TestHAZones_RVAL393_TheGoldenRefusalStays(t *testing.T) {
	got := hazErrs(t, hazDoc(t, false, ""))
	want, err := os.ReadFile("../../reference/golden_errors/multi-ha.errors")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(got) != strings.TrimSpace(string(want)) {
		t.Errorf("got %q, golden %q", got, want)
	}
}
