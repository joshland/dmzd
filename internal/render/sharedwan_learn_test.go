// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-SW-47 and R-SW-11: the pivot to active seeds the router's neighbour entry from the copied lease, starts the learning traffic (six gratuitous ARPs, the first
// four inside a second and a half, and five seconds of gateway pings) before dhcpcd is started, and says in one journal line when the gateway first answered.
func TestWanSh_RSW47_LearningTrafficBeforeDhcpcd(t *testing.T) {
	for _, f := range []string{"node-a-he.yml", "node-b-he.yml"} {
		wan := Render(sharedTunnelModel(t, f)).File("/usr/lib/dmz/ha/wan.sh")
		if wan == nil {
			t.Fatalf("%s: no wan.sh", f)
		}
		c := wan.Content
		at := func(s string) int {
			i := strings.Index(c, s)
			if i < 0 {
				t.Errorf("%s: wan.sh lacks %q", f, s)
			}
			return i
		}
		route := at("ip route replace default via \"$LEASE_ROUTER\"")
		neigh := at("ip neigh replace \"$LEASE_ROUTER\" lladdr \"$LEASE_ROUTER_MAC\" dev $WAN nud reachable")
		burst := at(" _burst \"$t0\"")
		probe := at(" _probe \"$t0\"")
		dhcpcd := at("$DHCPCD -b $WAN")
		if !(route < neigh && neigh < burst && burst < probe && probe < dhcpcd) {
			t.Errorf("%s: order must be route, neighbour seed, GARP burst, gateway pings, then dhcpcd; got %d %d %d %d %d", f, route, neigh, burst, probe, dhcpcd)
		}
		// the seeded entry is verified by a broadcast ARP request started with the other learning traffic, and a different answer replaces it
		verify := at(" _verify")
		if !(neigh < verify && verify < dhcpcd) {
			t.Errorf("%s: the broadcast verify must start after the seed and before dhcpcd", f)
		}
		at("/usr/bin/arping -b -f -w 2 -c 2 -I $WAN \"$g\"")
		at("ip neigh replace \"$g\" lladdr \"$got\" dev $WAN nud reachable")
		at("the ARP answer says $got, the entry was")
		at("if [ \"$STATE\" = _verify ]; then verify; exit 0; fi")
		at("for at in 0 0.2 0.5 1 2 30; do")
		at("ping -n -D -c 25 -i 0.2 -W 1 -I $WAN \"$g\"")
		at("log \"gateway $g answered $ms ms after the notify\"")
		at("if [ \"$STATE\" = _probe ]; then probe \"$2\"; exit 0; fi")
		// the MAC is checked again in the shell before it reaches `ip neigh` (the env file is data, R-SW-41)
		at("[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f])")
		if strings.Contains(c, "exactly four") {
			t.Errorf("%s: the header still says four gratuitous ARPs", f)
		}
	}
}
