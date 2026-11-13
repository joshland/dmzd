// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-HA-25 rule 5, R-HA-30, Q-HA-16: ha.damping is a schema 2 key; a value that is not a number or not whole seconds is refused, and so is a set of values
// that could not work (the same rule the guard applies at start, damp.Params.Validate).
func TestHADamping_RHA25_Validate(t *testing.T) {
	hdr := "schema_version: 2\nlan: {name: lan0}\nha:\n  enabled: true\n  damping:\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"nothing set", hdr + "    ha_link: {}\n", ""},
		{"a class", hdr + "    ha_link: {half_life: 30, hold_up: 2, suppress: 3000, reuse: 1500, penalty: 1000}\n", ""},
		{"float thresholds", hdr + "    wan: {suppress: 2500.5}\n", ""},
		{"role limit", hdr + "    role_limit: {changes: 3, window: 300, cooldown: 600}\n", ""},
		{"v1 refuses", "lan: {name: lan0}\nha: {enabled: true, damping: {ha_link: {}}}\n", "ha.damping: needs schema_version: 2"},
		{"needs ha enabled", "schema_version: 2\nlan: {name: lan0}\nha: {damping: {ha_link: {}}}\n", "ha.damping: needs ha.enabled: true"},
		{"not a mapping", "schema_version: 2\nlan: {name: lan0}\nha: {enabled: true, damping: 5}\n", "ha.damping: must be a mapping"},
		{"unknown class", hdr + "    colour: {half_life: 5}\n", "ha.damping.colour: unknown key"},
		{"unknown key", hdr + "    ha_link: {speed: 5}\n", "ha.damping.ha_link.speed: unknown key"},
		{"half life must be whole seconds", hdr + "    ha_link: {half_life: 2.5}\n", "ha.damping.ha_link.half_life: must be a whole number of seconds"},
		{"half life above 0", hdr + "    ha_link: {half_life: 0}\n", "ha.damping.ha_link.half_life: must be a whole number of seconds, 1 to 86400"},
		{"boolean is not a number", hdr + "    ha_link: {penalty: true}\n", "ha.damping.ha_link.penalty: must be a number above 0"},
		{"string is not a number", hdr + "    ha_link: {suppress: lots}\n", "ha.damping.ha_link.suppress: must be a number above 0"},
		{"negative hold up", hdr + "    ha_link: {hold_up: -1}\n", "ha.damping.ha_link.hold_up: must be a whole number of seconds, 0 to 86400"},
		{"suppress must exceed reuse", hdr + "    ha_link: {suppress: 900}\n", "ha.damping.ha_link: damp: suppress (900) must be above reuse (1000)"},
		{"max suppress too short to ever suppress", hdr + "    ha_link: {half_life: 10, max_suppress: 5}\n", "could never be suppressed"},
		{"half life alone moves the default max suppress", hdr + "    ha_link: {half_life: 1}\n", ""},
		{"pivot interval", hdr + "    pivot_min_interval: 10\n", ""},
		{"pivot interval off", hdr + "    pivot_min_interval: 0\n", ""},
		{"pivot interval range", hdr + "    pivot_min_interval: 301\n", "ha.damping.pivot_min_interval: must be a whole number of seconds, 0 to 300"},
		{"pivot interval not whole", hdr + "    pivot_min_interval: 2.5\n", "ha.damping.pivot_min_interval: must be a whole number of seconds"},
		{"role limit unknown key", hdr + "    role_limit: {often: 3}\n", "ha.damping.role_limit.often: unknown key"},
		{"role limit changes", hdr + "    role_limit: {changes: 0}\n", "ha.damping.role_limit.changes: must be a whole number, 1 to 1000"},
		{"role limit window", hdr + "    role_limit: {window: 0}\n", "ha.damping.role_limit.window: must be a whole number of seconds, 1 to 604800"},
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
