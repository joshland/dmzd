// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestLLDP_RLINK14_Validate: `lldp: {enabled, advertise}` is a schema 2 key at the top level and on wan, each lan zone and ha.interface; `advertise` is
// refused on the WAN; unknown keys and non-booleans are refused (R-LINK-14).
func TestLLDP_RLINK14_Validate(t *testing.T) {
	const v2 = "schema_version: 2\nhostname: fw\n"
	wan := func(x string) string { return "wan: {name: wan0, address: 203.0.113.2/29" + x + "}\n" }
	lan := func(x string) string { return "lan: {name: lan0, address: 10.20.0.2/24" + x + "}\n" }
	multi := func(x string) string {
		return "lan:\n  - {name: a, address: 10.20.0.2/24}\n  - {name: b, address: 10.30.0.2/24" + x + "}\n"
	}
	ha := func(x string) string {
		return "ha:\n  enabled: true\n  role: primary\n  interface: {name: ha0, address: 192.168.255.1/30" + x + "}\n  peer: 192.168.255.2\n  vip: {lan: 10.20.0.1/24}\n"
	}
	for _, tc := range []struct{ name, yml, want string }{
		{"absent", v2 + wan("") + lan(""), ""},
		{"top", v2 + "lldp: {enabled: true, advertise: true}\n" + wan("") + lan(""), ""},
		{"top, receive only", v2 + "lldp: {enabled: true}\n" + wan("") + lan(""), ""},
		{"wan receive", v2 + wan(", lldp: {enabled: true}") + lan(""), ""},
		{"wan advertise false", v2 + wan(", lldp: {enabled: true, advertise: false}") + lan(""), ""},
		{"wan advertise accepted", v2 + wan(", lldp: {advertise: true}") + lan(""), ""}, // Q-LINK-2 amendment: allowed, warned about (AL-LINK-1)
		{"lan advertise", v2 + wan("") + lan(", lldp: {enabled: true, advertise: true}"), ""},
		{"zone advertise", v2 + wan("") + multi(", lldp: {advertise: true, enabled: true}"), ""},
		{"zone bad value", v2 + wan("") + multi(", lldp: {enabled: yes please}"), "lan[1].lldp.enabled: must be true or false"},
		{"ha interface", v2 + wan("") + lan("") + ha(", lldp: {enabled: true, advertise: true}"), ""},
		{"top not a map", v2 + "lldp: true\n" + wan("") + lan(""), "lldp: must be a mapping"},
		{"top unknown key", v2 + "lldp: {mode: routers-only}\n" + wan("") + lan(""), "lldp.mode: unknown key"},
		{"lan unknown key", v2 + wan("") + lan(", lldp: {send: true}"), "lan.lldp.send: unknown key"},
		{"not a bool", v2 + "lldp: {enabled: 1}\n" + wan("") + lan(""), "lldp.enabled: must be true or false"},
		{"schema 1", "hostname: fw\nlldp: {enabled: true}\n" + wan("") + lan(""), "lldp: needs schema_version: 2"},
		{"schema 1 on a link", "hostname: fw\n" + wan("") + lan(", lldp: {enabled: true}"), "lan.lldp: needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range Validate(doc) {
				if strings.Contains(e, "lldp") {
					got = append(got, e)
				}
			}
			joined := strings.Join(got, "; ")
			if tc.want == "" && joined != "" || !strings.Contains(joined, tc.want) {
				t.Errorf("want %q, got %q (all: %v)", tc.want, joined, Validate(doc))
			}
		})
	}
}
