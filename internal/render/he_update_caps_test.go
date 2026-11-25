// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-HE-5, R-HE-6, R-SEC-25 (report-62). TestHE_RHE5_Report62_UpdateUnitMayRepointTheTunnel: on a DHCP WAN the update first runs
// `ip tunnel change he-<wan> local <ip>` (R-HE-6 step 4), which needs CAP_NET_ADMIN. With an empty bounding set it failed before writing any
// state, so the timer never told the broker anything ("last never"). The unit keeps exactly that one capability and the rest of its confinement.
func TestHE_RHE5_Report62_UpdateUnitMayRepointTheTunnel(t *testing.T) {
	for _, ex := range []string{"gateway-6in4", "gateway-ha-6in4"} {
		text, ok := fileText(renderExample(t, ex), "/etc/systemd/system/dmz-he-update.service")
		if !ok {
			t.Fatalf("%s: no update unit", ex)
		}
		if !strings.Contains(text, "\nCapabilityBoundingSet=CAP_NET_ADMIN\n") || strings.Contains(text, "\nAmbientCapabilities=") {
			t.Errorf("%s: the update cannot re-point the tunnel, or holds more than CAP_NET_ADMIN:\n%s", ex, text)
		}
		if !strings.Contains(text, "\nNoNewPrivileges=yes\n") || !strings.Contains(text, "\nProtectSystem=strict\n") {
			t.Errorf("%s: confinement lost:\n%s", ex, text)
		}
	}
}
