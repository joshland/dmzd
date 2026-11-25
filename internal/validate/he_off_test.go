// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"
)

// R-HE-7. TestHE_RHE7_EnabledKey: wan.ipv6.tunnel.enabled is a boolean; with false the tunnel's settings are still checked.
func TestHE_RHE7_EnabledKey(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-6in4.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	with := func(v string) string {
		return strings.Replace(base, "    tunnel:\n", "    tunnel:\n      enabled: "+v+"\n", 1)
	}
	for _, tc := range []struct{ name, text, want string }{
		{"absent", base, ""},
		{"true", with("true"), ""},
		{"false", with("false"), ""},
		{"not a boolean", with("sometimes"), "wan.ipv6.tunnel.enabled: must be true or false"},
		{"off is still checked", strings.Replace(with("false"), "server_ipv4: 216.66.22.2", "server_ipv4: 224.0.0.1", 1), "wan.ipv6.tunnel.server_ipv4: must be a unicast address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := validateText(t, tc.text)
			if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
				t.Errorf("errors %q, want %q", got, tc.want)
			}
		})
	}
}
