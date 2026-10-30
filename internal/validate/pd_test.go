// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func TestCheckPD(t *testing.T) {
	base := "schema_version: 2\nlan: {name: lan0}\nipv6_pd:\n  enabled: true\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"valid", base + "  zones: {lan0: {subnet_id: 0}}\n", ""},
		{"valid with a hint and dns", base + "  hint: 60\n  zones: {lan0: {subnet_id: 15, dns: true}}\n", ""},
		{"disabled", "schema_version: 2\nipv6_pd: {enabled: false}\n", ""},
		{"needs schema 2", "lan: {name: lan0}\nipv6_pd: {enabled: true, zones: {lan0: {subnet_id: 0}}}\n", "ipv6_pd: needs schema_version: 2"},
		{"hint too small", base + "  hint: 40\n  zones: {lan0: {subnet_id: 0}}\n", "ipv6_pd.hint"},
		{"hint too big", base + "  hint: 64\n  zones: {lan0: {subnet_id: 0}}\n", "ipv6_pd.hint"},
		{"zones missing", base, "ipv6_pd.zones: must be a mapping"},
		{"unknown zone", base + "  zones: {lan9: {subnet_id: 0}}\n", "is not a LAN zone"},
		{"subnet id out of range for the hint", base + "  hint: 62\n  zones: {lan0: {subnet_id: 4}}\n", "from 0 to 3"},
		{"subnet id missing", base + "  zones: {lan0: {}}\n", "subnet_id"},
		{"unknown key", base + "  zones: {lan0: {subnet_id: 0, colour: red}}\n", "colour: unknown key"},
		{"with ha", base + "  zones: {lan0: {subnet_id: 0}}\nha: {enabled: true}\n", "not supported with ha"},
		{"with wan ipv6", base + "  zones: {lan0: {subnet_id: 0}}\nwan: {ipv6: {mode: slaac}}\n", "cannot be combined with wan.ipv6"},
		{"zone with its own ipv6", "schema_version: 2\nlan: {name: lan0, ipv6: {prefix: '2001:db8::/64'}}\nipv6_pd: {enabled: true, zones: {lan0: {subnet_id: 0}}}\n", "its own ipv6 section"},
		{"duplicate subnet id", "schema_version: 2\nlan: [{name: a}, {name: b}]\nipv6_pd: {enabled: true, zones: {a: {subnet_id: 1}, b: {subnet_id: 1}}}\n", "already used by zone a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkPD(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
