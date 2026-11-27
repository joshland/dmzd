// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"slices"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-SW-46, Q-HA-35: dhcpcd-wan.conf (its whitelist is wan.dhcp_servers) notifies "restart dhcpcd-wan", so a changed pin acts on the node that holds the
// shared WAN at once instead of at the next pivot. The handler is one the apply knows (R-APPLY-6).
func TestSharedWan_RSW46_DhcpcdConfNotifiesItsRestart(t *testing.T) {
	for _, ex := range []string{"gateway-ha-shared-wan", "gateway-ha-shared-wan-secondary", "gateway-ha-shared-wan-lab"} {
		f := renderExample(t, ex).File(paths.DhcpcdConf)
		if f == nil {
			t.Fatalf("%s: no %s", ex, paths.DhcpcdConf)
		}
		if !slices.Contains(f.Notify, "restart dhcpcd-wan") {
			t.Errorf("%s: %s notifies %v", ex, paths.DhcpcdConf, f.Notify)
		}
	}
}
