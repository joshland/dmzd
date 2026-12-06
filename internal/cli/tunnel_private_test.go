// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestWarnings_RV614_PrivateTunnelAddress: a 6in4 tunnel whose local address is private (local_ipv4, else the static WAN address) gives a warning
// (Q-V6-3); a public one, and a DHCP WAN with local_ipv4 auto, give none. The warning was missing before.
func TestWarnings_RV614_PrivateTunnelAddress(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-6in4.yml"))
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	static := func(addr string) string {
		return strings.Replace(base, "  address: dhcp\n", "  address: "+addr+"\n  gateway: "+strings.SplitN(addr, ".", 4)[0]+"."+strings.SplitN(addr, ".", 4)[1]+"."+strings.SplitN(addr, ".", 4)[2]+".1\n", 1)
	}
	withLocal := func(doc, ip string) string {
		return strings.Replace(doc, "      mtu: 1480\n", "      mtu: 1480\n      local_ipv4: "+ip+"\n", 1)
	}
	for _, tc := range []struct {
		name, doc string
		want      bool
	}{
		{"dhcp WAN, auto", base, false},
		{"static public WAN", static("198.51.100.2/24"), false},
		{"static private WAN", static("192.168.1.2/24"), true},
		{"static CGNAT WAN", static("100.64.3.2/24"), true},
		{"private local_ipv4 on a dhcp WAN", withLocal(base, "10.0.0.2"), true},
	} {
		d, err := config.Parse([]byte(tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(d.(*config.Map))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := strings.Join(Warnings(m), "\n")
		if has := strings.Contains(got, "is private, so the box is behind NAT"); has != tc.want {
			t.Errorf("%s: warning %v, want %v: %q", tc.name, has, tc.want, got)
		}
	}
}
