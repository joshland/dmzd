// SPDX-License-Identifier: GPL-2.0-only

package status

import (
	"os"
	"strings"
	"testing"
)

// TestStatus_RLINK16_WanAdvertiseWarning: `dmzctl status` carries the persistent warning of AL-LINK-1 at the top for as long as the WAN sends LLDP, and says
// nothing without it (R-LINK-14, Q-LINK-2 amendment).
func TestStatus_RLINK16_WanAdvertiseWarning(t *testing.T) {
	plain, err := os.ReadFile("../../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cfg  string
		warn bool
	}{
		{"default", string(plain), false},
		{"the WAN advertises", strings.Replace(string(plain), "wan:\n", "wan:\n  lldp: {advertise: true}\n", 1), true},
		{"the top-level default never reaches the WAN", strings.Replace(string(plain), "hostname: fw-a\n", "hostname: fw-a\nlldp: {enabled: true, advertise: true}\n", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t, "")
			write(t, e.cfg, tc.cfg)
			e.status()
			out := e.out.String()
			got := strings.Contains(out, "AL-LINK-1")
			if got != tc.warn {
				t.Fatalf("warning present=%v, want %v:\n%s", got, tc.warn, out)
			}
			if tc.warn && (!strings.Contains(out, "wan0") || strings.Index(out, "AL-LINK-1") > strings.Index(out, "Links")) {
				t.Errorf("the warning names the WAN and comes before the links:\n%s", out)
			}
		})
	}
}
