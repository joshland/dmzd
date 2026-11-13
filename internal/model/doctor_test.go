// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestEffectiveMTUTargets_RDOC3: absent key = the four built-in defaults (Q-NET-4), a list replaces them, an empty list is probes off.
func TestEffectiveMTUTargets_RDOC3(t *testing.T) {
	base, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(base), "schema_version: 1", "schema_version: 2", 1)
	if !strings.Contains(text, "schema_version: 2") {
		text = "schema_version: 2\n" + text
	}
	defaults := []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111"}
	for _, tc := range []struct {
		name, extra string
		want        []string
	}{
		{"absent", "", defaults},
		{"section without the key", "doctor: {}\n", defaults},
		{"owner's list, either family", "doctor: {mtu_target: [9.9.9.9, '2620:fe::fe']}\n", []string{"9.9.9.9", "2620:fe::fe"}},
		{"empty list", "doctor: {mtu_target: []}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(text + "\n" + tc.extra))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			var want []netip.Addr
			for _, s := range tc.want {
				want = append(want, netip.MustParseAddr(s))
			}
			got := m.EffectiveMTUTargets()
			if len(got) != len(want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Errorf("target %d: got %v, want %v", i, got[i], want[i])
				}
			}
		})
	}
}
