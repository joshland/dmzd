// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// R-HE-7. TestHE_RHE7_TunnelSwitch: `wan.ipv6.tunnel.enabled: false` renders no tunnel device or network, no protocol-41 rule, no update
// files or units and no router advertisement of the LAN prefix; `enabled: true` renders byte for byte what the file without the key renders.
func TestHE_RHE7_TunnelSwitch(t *testing.T) {
	for _, ex := range []string{"gateway-6in4", "gateway-ha-6in4"} {
		t.Run(ex, func(t *testing.T) {
			b, err := os.ReadFile("../../reference/examples/" + ex + ".yml")
			if err != nil {
				t.Fatal(err)
			}
			base := string(b)
			if strings.Count(base, "    tunnel:\n") != 1 {
				t.Fatal("example changed")
			}
			with := func(v string) string {
				return strings.Replace(base, "    tunnel:\n", "    tunnel:\n      enabled: "+v+"\n", 1)
			}
			was, on, off := renderDoc(t, base), renderDoc(t, with("true")), renderDoc(t, with("false"))
			if len(on) != len(was) {
				t.Errorf("enabled: true renders %d files, without the key %d", len(on), len(was))
			}
			for p, v := range was {
				if !bytes.Equal(on[p], v) {
					t.Errorf("enabled: true changes %s", p)
				}
			}
			for p := range was {
				if strings.Contains(p, "tunnel-he-") || strings.Contains(p, "he-update") {
					if _, ok := off[p]; ok {
						t.Errorf("enabled: false still renders %s", p)
					}
				}
			}
			for p, v := range off {
				if strings.Contains(string(v), "l4proto 41") {
					t.Errorf("enabled: false: %s keeps the protocol-41 rule", p)
				}
				if strings.Contains(string(v), "he-wan0") {
					t.Errorf("enabled: false: %s names the tunnel device", p)
				}
				if strings.Contains(string(v), "2001:470:1f0f:abc::/64") && (strings.Contains(p, "radvd") || strings.Contains(string(v), "[IPv6Prefix]")) {
					t.Errorf("enabled: false: %s announces the LAN prefix", p)
				}
			}
			if !strings.Contains(string(was["etc__dmz__nftables.nft"]), "l4proto 41") {
				t.Fatal("the base example has no protocol-41 rule: the test proves nothing")
			}
		})
	}
}
