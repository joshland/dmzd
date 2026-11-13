// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestCheckDoctor_RDOC3: the `doctor` section is schema 2 only; mtu_target is a list of unique unicast addresses of either family, and may be empty.
func TestCheckDoctor_RDOC3(t *testing.T) {
	v2 := "schema_version: 2\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"absent", v2 + "lan: {name: lan0}\n", ""},
		{"both families", v2 + "doctor: {mtu_target: [8.8.8.8, '2001:4860:4860::8888', 9.9.9.9]}\n", ""},
		{"empty list switches the probes off", v2 + "doctor: {mtu_target: []}\n", ""},
		{"section without the key", v2 + "doctor: {}\n", ""},
		{"needs schema 2", "doctor: {mtu_target: [8.8.8.8]}\n", "doctor: needs schema_version: 2"},
		{"not a mapping", v2 + "doctor: yes\n", "doctor: must be a mapping"},
		{"unknown key", v2 + "doctor: {colour: red}\n", "doctor.colour: unknown key"},
		{"not a list", v2 + "doctor: {mtu_target: 8.8.8.8}\n", "must be a list of addresses"},
		{"not an address", v2 + "doctor: {mtu_target: [dns.google]}\n", "doctor.mtu_target[0]: must be an IPv4 or IPv6 address"},
		{"loopback", v2 + "doctor: {mtu_target: ['127.0.0.1']}\n", "unicast address a router forwards"},
		{"link-local", v2 + "doctor: {mtu_target: ['fe80::1']}\n", "unicast address a router forwards"},
		{"duplicate", v2 + "doctor: {mtu_target: [8.8.8.8, 1.1.1.1, 8.8.8.8]}\n", "doctor.mtu_target[2]: listed twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkDoctor(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
