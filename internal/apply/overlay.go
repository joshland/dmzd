// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// overlaySleep and overlayWait are the poll of the overlay link; tests replace the sleep.
var (
	overlaySleep = time.Sleep
	overlayWait  = 15 * time.Second
	// overlayReconfigureAfter: how long the inner address may be missing before the apply asks networkd to put it back (report-59)
	overlayReconfigureAfter = 3 * time.Second
)

// overlayEndpointStep (Q-HA-9): systemd-networkd cannot resolve a scoped link-local Endpoint= (rig run 110), so the netdev has none and the apply sets it on
// wgha0 with `wg set ... endpoint [fe80::x%dev]:port` (wg resolves the endpoint with getaddrinfo, which accepts a numeric scoped literal; not yet proven on a rig).
// It waits for networkd to create the link and sets the endpoint only when the live one differs, so an unchanged second apply reports no change;
// a re-paired peer (new ll address) differs and is set again. After a boot dmz-ha-overlay-endpoint.service does the same.
func (e *Engine) overlayEndpointStep(ctx context.Context) {
	o := e.in.Extras.LinkOverlay
	if !e.live() || !o.Active() {
		return
	}
	for waited := time.Duration(0); !e.run(ctx, "ip", "link", "show", "dev", o.Iface).OK(); waited += time.Second {
		if waited >= overlayWait {
			e.say("overlay %s did not appear within %s: endpoint not set", o.Iface, overlayWait)
			return
		}
		overlaySleep(time.Second)
	}
	e.overlayAddressStep(ctx, o)
	want := o.Endpoint()
	r := e.run(ctx, "wg", "show", o.Iface, "endpoints")
	for _, l := range strings.Split(r.Stdout, "\n") {
		f := strings.Fields(l)
		if r.OK() && len(f) == 2 && f[0] == o.PeerKey && sameEndpoint(f[1], want) {
			return
		}
	}
	if r := e.run(ctx, "wg", "set", o.Iface, "peer", o.PeerKey, "endpoint", want); !r.OK() {
		e.say("wg set %s endpoint: %s", o.Iface, strings.TrimSpace(r.Stderr))
		return
	}
	e.report.change("set the endpoint of %s to %s", o.Iface, want)
}

// sameEndpoint compares two "[addr%scope]:port" texts without the scope: wg prints the scope or not depending on its version.
func sameEndpoint(a, b string) bool {
	strip := func(s string) string {
		if i := strings.Index(s, "%"); i >= 0 {
			if j := strings.Index(s[i:], "]"); j >= 0 {
				return s[:i] + s[i+j:]
			}
		}
		return s
	}
	return strip(a) == strip(b)
}

// overlayAddressStep (R-SW-43, report-13): Kea's HA listener and conntrackd bind the inner address of the overlay, so the services that follow in this apply
// (dhcp, ha) must not start before networkd has put it on the device. It waits for the address, bounded like the link; and a device that this apply deleted
// and networkd recreated drops the sockets bound to it, so Kea and conntrackd are restarted once it is back (the early try-restart of step 13 ran before it).
func (e *Engine) overlayAddressStep(ctx context.Context, o *model.LinkOverlay) {
	if !o.Self.IsValid() {
		return
	}
	up := false
	for waited := time.Duration(0); ; waited += time.Second {
		r := e.run(ctx, "ip", "-6", "-o", "addr", "show", "dev", o.Iface, "to", o.Self.String()+"/128")
		if r.OK() && strings.Contains(r.Stdout, o.Self.String()+"/") {
			up = true
			break
		}
		if waited == overlayReconfigureAfter {
			// report-59: a global disable_ipv6 0 -> 1 in this apply (IPv6 turned off) strips the inner address, and networkd does not restore it on a link
			// whose file did not change. Ask once; a link that is merely slow is not harmed by a reconfigure.
			if r := e.run(ctx, "networkctl", "reconfigure", o.Iface); r.OK() {
				e.report.change("reconfigured %s: its address %s was gone", o.Iface, o.Self)
			} else {
				e.say("networkctl reconfigure %s: %s", o.Iface, strings.TrimSpace(r.Stderr))
			}
		}
		if waited >= overlayWait {
			e.say("overlay %s has no address %s within %s: the units that bind it retry (Restart=on-failure)", o.Iface, o.Self, overlayWait)
			break
		}
		overlaySleep(time.Second)
	}
	if up && e.overlayDropped {
		e.run(ctx, "systemctl", "try-restart", e.family().Unit("kea-dhcp4.service"), "conntrackd.service")
		e.report.change("try-restart of kea-dhcp4 and conntrackd after the recreated link %s", o.Iface)
	}
}
