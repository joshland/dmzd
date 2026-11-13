// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-VAL-440. TestShaping_RVAL440_Section: wan.shaping needs both rates with units, knows its keys, refuses schema 1 and an IFB name that does not fit.
func TestShaping_RVAL440_Section(t *testing.T) {
	v2 := "schema_version: 2\nlan: {name: lan0}\nwan: {name: wan0, shaping: "
	for _, tc := range []struct{ name, yml, want string }{
		{"valid, defaults", v2 + "{down: 450mbit, up: 40mbit}}\n", ""},
		{"valid, all keys", v2 + "{down: 1gbit, up: 38.5mbit, overhead: pppoe-ptm, nat: false, ack_filter: true}}\n", ""},
		{"valid, byte overhead", v2 + "{down: 450mbit, up: 40mbit, overhead: 18}}\n", ""},
		{"valid, kbit", v2 + "{down: 900kbit, up: 300kbit}}\n", ""},
		{"down missing", v2 + "{up: 40mbit}}\n", "wan.shaping.down: required"},
		{"up missing", v2 + "{down: 450mbit}}\n", "wan.shaping.up: required"},
		{"both missing", v2 + "{}}\n", "wan.shaping.down: required"},
		{"rate without unit", v2 + "{down: 450, up: 40mbit}}\n", "wan.shaping.down: must be a rate with a unit"},
		{"rate in the wrong case", v2 + "{down: 450Mbit, up: 40mbit}}\n", "wan.shaping.down: must be a rate with a unit"},
		{"rate zero", v2 + "{down: 0mbit, up: 40mbit}}\n", "wan.shaping.down: must be a rate with a unit"},
		{"rate unknown unit", v2 + "{down: 450mbps, up: 40mbit}}\n", "wan.shaping.down: must be a rate with a unit"},
		{"unknown overhead keyword", v2 + "{down: 450mbit, up: 40mbit, overhead: wifi}}\n", "wan.shaping.overhead: must be one of"},
		{"overhead out of range", v2 + "{down: 450mbit, up: 40mbit, overhead: 1000}}\n", "wan.shaping.overhead: 1000 bytes is outside"},
		{"nat not a bool", v2 + "{down: 450mbit, up: 40mbit, nat: maybe}}\n", "wan.shaping.nat: must be true or false"},
		{"unknown key", v2 + "{down: 450mbit, up: 40mbit, percent: 95}}\n", "wan.shaping.percent: unknown key"},
		{"not a mapping", v2 + "450mbit}\n", "wan.shaping: must be a mapping"},
		{"schema 1 refused", "lan: {name: lan0}\nwan: {name: wan0, shaping: {down: 450mbit, up: 40mbit}}\n", "wan.shaping: needs schema_version: 2"},
		{"IFB name too long", "schema_version: 2\nlan: {name: lan0}\nwan: {name: wanlongname1, shaping: {down: 450mbit, up: 40mbit}}\n", "ifb-wanlongname1 is longer than 15"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkShaping(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// R-VAL-440. TestShaping_RVAL440_InTheFullList: Validate reports the shaping errors with the others, and `shaping` is a known key of `wan` (so schema 1 gets
// the one explaining error, not "unknown key").
func TestShaping_RVAL440_InTheFullList(t *testing.T) {
	doc, err := config.Parse([]byte("lan: {name: lan0}\nwan: {name: wan0, shaping: {down: 450mbit, up: 40mbit}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(Validate(doc), "; ")
	if !strings.Contains(got, "wan.shaping: needs schema_version: 2") || strings.Contains(got, "wan.shaping: unknown key") {
		t.Errorf("got %q", got)
	}
}

// R-NET-12. TestShaping_RNET12_ShapedInterface: the IFB device is named after the WAN interface, or after the underlay with a shared WAN.
func TestShaping_RNET12_ShapedInterface(t *testing.T) {
	for _, tc := range []struct{ yml, want string }{
		{"wan: {name: wan0}\n", "wan0"},
		{"wan: {link: eth9, name: wan0}\n", "eth9"},
		{"wan: {name: wan0}\nha: {wan: {shared: true}}\n", "wan0p"},
		{"wan: {name: wan0}\nha: {wan: {shared: true, underlay_name: uplink}}\n", "uplink"},
	} {
		doc, err := config.Parse([]byte(tc.yml))
		if err != nil {
			t.Fatal(err)
		}
		if got := shapedInterface(doc.(dict)); got != tc.want {
			t.Errorf("%q: got %s, want %s", tc.yml, got, tc.want)
		}
	}
}
