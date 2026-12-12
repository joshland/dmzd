// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-ALERT-14. TestWanMonitor_RALERT14_Section: wan.monitor needs schema 2, knows its keys and checks its targets and times.
func TestWanMonitor_RALERT14_Section(t *testing.T) {
	v2 := "schema_version: 2\nlan: {name: lan0}\nwan: {name: wan0, monitor: "
	for _, tc := range []struct{ name, yml, want string }{
		{"enabled", v2 + "{enabled: true}}\n", ""},
		{"off", v2 + "{enabled: false}}\n", ""},
		{"all targets", v2 + "{enabled: true, targets: [gateway, dhcp_dns, public, 192.0.2.7], interval: 10s, down_after: 2m}}\n", ""},
		{"unknown key", v2 + "{enabled: true, port: 7}}\n", "wan.monitor.port: unknown key"},
		{"bad target", v2 + "{enabled: true, targets: [google]}}\n", "wan.monitor.targets"},
		{"not a mapping", v2 + "true}\n", "wan.monitor: must be a mapping"},
		{"schema 1 refused", "lan: {name: lan0}\nwan: {name: wan0, monitor: {enabled: true}}\n", "wan.monitor: needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkWanMonitor(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// R-NET-15, Q-NET-10: wan.suppress_garp is a boolean of schema 2; the full validator knows the key.
func TestWanGarp_RNET15_SuppressGarpIsABooleanOfSchema2(t *testing.T) {
	v2 := "schema_version: 2\nlan: {name: lan0}\nwan: {name: wan0, suppress_garp: "
	for _, tc := range []struct{ name, yml, want string }{
		{"true", v2 + "true}\n", ""},
		{"false", v2 + "false}\n", ""},
		{"not a boolean", v2 + "sometimes}\n", "wan.suppress_garp: must be true or false"},
		{"schema 1 refused", "lan: {name: lan0}\nwan: {name: wan0, suppress_garp: true}\n", "wan.suppress_garp: needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkWanMonitor(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
