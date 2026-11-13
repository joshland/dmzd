// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-HA-33: a VIP pair has no shared WAN address, so its guard follows no lease: the sync gate ends without a pull, writes no lease file and logs no
// "no lease" complaint, while a shared-WAN guard (the default Config) still copies the active node's lease.
func TestGuard_RHA33_VipPairPullsNoLease(t *testing.T) {
	for _, c := range []struct {
		name    string
		noLease bool
	}{{"vip pair", true}, {"shared wan", false}} {
		a := newTestGuard(t, "primary")
		b := newTestGuard(t, "secondary", func(c2 *Config) { c2.NoLease = c.noLease })
		b.sys.peer = a.guard
		b.clock.set(a.clock.Now())
		a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
		a.sys.setFile(paths.HALeaseEnv, leaseEnv)
		b.guard.syncStart()
		_, pulled := b.sys.get(paths.DhcpcdLeaseDir + "/wan0.lease")
		if pulled == c.noLease {
			t.Errorf("%s: lease pulled %v", c.name, pulled)
		}
		if !b.guard.flagsLease || !b.guard.flagsCT {
			t.Errorf("%s: the sync gate did not finish", c.name)
		}
		if strings.Contains(b.sys.logged()+strings.Join(b.guard.machine.Events, "\n"), "no lease from the peer") {
			t.Errorf("%s: a complaint about a lease that is not wanted", c.name)
		}
	}
}
