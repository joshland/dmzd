// SPDX-License-Identifier: GPL-2.0-only

package provider

import "testing"

// R-API-24, report-105: Terraform's yamlencode text against the box's re-encoding of the same document (rig run 1291, TF.idempotent).
func TestSameDocument_RAPI24_LayoutIsNotAChange(t *testing.T) {
	tf := "\"firewall\":\n  \"wan_to_local\":\n  - \"icmp\"\n  - \"ssh\"\n\"lan\":\n- \"address\": \"192.168.88.1/24\"\n  \"dhcp\":\n    \"range\":\n    - \"192.168.88.100\"\n    - \"192.168.88.199\"\n\"schema_version\": 2\n"
	box := "schema_version: 2\n# the shared part\nlan:\n  - address: 192.168.88.1/24\n    dhcp:\n      range: [192.168.88.100, 192.168.88.199]\nfirewall:\n  wan_to_local: [icmp, ssh]\n"
	for _, c := range []struct {
		name string
		a, b string
		want bool
	}{
		{"identical", tf, tf, true},
		{"another layout", tf, box, true},
		{"a value changed", tf, "schema_version: 2\nlan:\n  - address: 192.168.88.1/24\n    dhcp:\n      range: [192.168.88.100, 192.168.88.199]\nfirewall:\n  wan_to_local: [icmp]\n", false},
		{"a number is not its string", "a: 2\n", "a: \"2\"\n", false},
		{"unparsable", tf, "a: [", false},
	} {
		if got := sameDocument(c.a, c.b); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
