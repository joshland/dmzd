// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-SW-35 (Q-HA-4): a schema 2 shared-WAN node has a default route through the LAN VIP while standby; the MASTER pivot removes it before the shared WAN comes up.
func TestSharedWAN_RSW35_StandbyDefaultRouteViaTheVIP(t *testing.T) {
	for _, f := range []string{"node-a-he.yml", "node-b-he.yml"} {
		wan := Render(sharedTunnelModel(t, f)).File("/usr/lib/dmz/ha/wan.sh")
		if wan == nil {
			t.Fatalf("%s: no wan.sh", f)
		}
		c := wan.Content
		route := "default via 10.20.0.1 dev "
		add := strings.Index(c, "ip route replace "+route)
		del := strings.Index(c, "ip route del "+route)
		if add < 0 || del < 0 || !strings.Contains(c, " metric 2000") {
			t.Fatalf("%s: wan.sh lacks the standby route (add %d, del %d):\n%s", f, add, del, c)
		}
		if up, down := strings.Index(c, "\nup() {"), strings.Index(c, "\ndown() {"); !(up < del && del < strings.Index(c[up:], "ip link add")+up && down < add) {
			t.Errorf("%s: the route must be removed at the start of up() before the shared WAN is created, and added in down(); up %d del %d down %d add %d", f, up, del, down, add)
		}
		if !strings.Contains(c, "BACKUP|FAULT) ip route replace") {
			t.Errorf("%s: only BACKUP and FAULT add the standby route, not STOP:\n%s", f, c)
		}
	}
}
