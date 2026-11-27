// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Q-HA-34: ha.wan_check.fall is a whole number from 1 to 10 in an HA document; nothing else goes in ha.wan_check.
func TestHAWanCheck_QHA34_Validate(t *testing.T) {
	hdr := "lan: {name: lan0}\nha:\n  enabled: true\n  wan_check: "
	for _, tc := range []struct{ name, yml, want string }{
		{"fall 3", hdr + "{fall: 3}\n", ""},
		{"fall 1", hdr + "{fall: 1}\n", ""},
		{"fall 10", hdr + "{fall: 10}\n", ""},
		{"empty mapping keeps the default", hdr + "{}\n", ""},
		{"schema 2", "schema_version: 2\n" + hdr + "{fall: 4}\n", ""},
		{"fall 0", hdr + "{fall: 0}\n", "ha.wan_check.fall: must be a whole number from 1 to 10"},
		{"fall 11", hdr + "{fall: 11}\n", "ha.wan_check.fall: must be a whole number from 1 to 10"},
		{"fall not whole", hdr + "{fall: 2.5}\n", "ha.wan_check.fall: must be a whole number from 1 to 10"},
		{"fall a string", hdr + "{fall: three}\n", "ha.wan_check.fall: must be a whole number from 1 to 10"},
		{"unknown key", hdr + "{interval: 2}\n", "ha.wan_check.interval: unknown key"},
		{"not a mapping", hdr + "3\n", "ha.wan_check: must be a mapping"},
		{"needs ha enabled", "lan: {name: lan0}\nha: {wan_check: {fall: 3}}\n", "ha.wan_check: needs ha.enabled: true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkHALink(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
