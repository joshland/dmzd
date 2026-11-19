// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func renderDoc(t *testing.T, text string) map[string][]byte {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m).Snapshot()
}

// TestAssign_RV615_RendersAsTheExplicitPrefix: a LAN with `assign: n` renders byte for byte like the same config written
// with the /64 that slot names, with and without `routed:` (Q-V6-5: the assigned prefix flows everywhere as an explicit one).
func TestAssign_RV615_RendersAsTheExplicitPrefix(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-6in4.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	const explicit = `ipv6: {prefix: "2001:470:1f0f:abc::/64"}`
	if !strings.Contains(base, explicit) {
		t.Fatal("example changed")
	}
	withRouted := func(s, routed string) string {
		return strings.Replace(s, "      mtu: 1480\n", "      mtu: 1480\n      routed: "+routed+"\n", 1)
	}
	for _, tc := range []struct{ name, routed, assign string }{
		{"a /48, slot 0xabc", `["2001:470:1f0f::/48"]`, "2748"},
		{"two /64s, second one", `["2001:470:1f0f:1::/64", "2001:470:1f0f:abc::/64"]`, "1"},
		{"a /64 then a /48", `["2001:470:1f0d:1::/64", "2001:470:1f0f::/48"]`, "2749"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assigned := renderDoc(t, withRouted(strings.Replace(base, explicit, "ipv6: {assign: "+tc.assign+"}", 1), tc.routed))
			for name, w := range map[string]map[string][]byte{
				"explicit with routed":    renderDoc(t, withRouted(base, tc.routed)),
				"explicit without routed": renderDoc(t, base),
			} {
				if len(assigned) != len(w) {
					t.Fatalf("%s: %d files against %d", name, len(assigned), len(w))
				}
				for k, v := range assigned {
					if !bytes.Equal(v, w[k]) {
						t.Errorf("%s: %s differs", name, k)
					}
				}
			}
			found := false
			for _, v := range assigned {
				if bytes.Contains(v, []byte("2001:470:1f0f:abc::/64")) {
					found = true
				}
			}
			if !found {
				t.Errorf("the assigned prefix is in no rendered file")
			}
		})
	}
}
