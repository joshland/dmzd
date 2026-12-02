// SPDX-License-Identifier: GPL-2.0-only

package ha

import "testing"

// R-HA-43: for the lease the peer is heard only through its guard (state or a link-local heartbeat); a ping alone is the host, not the guard, and a host whose guard is hung must not
// keep the standby from taking the lease once the dead-man check has taken it out of MASTER.
func TestGuardHeard_RHA43_APingIsNotTheGuard(t *testing.T) {
	ll := func(up bool) []LLState { return []LLState{{Iface: "ha0", Up: up}} }
	cases := []struct {
		name string
		o    Obs
		want bool
	}{
		{"link-local up", Obs{LL: ll(true)}, true},
		{"state over the sync channel", Obs{LL: ll(false), Peer: &PeerState{VRRP: "BACKUP"}}, true},
		{"only pings answer, link-local down", Obs{LL: ll(false), HAPing: true, LANPing: true}, false},
		{"nothing", Obs{LL: ll(false)}, false},
		{"no link-local path: the class decides as before (a ping counts)", Obs{HAPing: true}, true},
		{"no link-local path, nothing", Obs{}, false},
	}
	for _, c := range cases {
		if got := c.o.GuardHeard(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
