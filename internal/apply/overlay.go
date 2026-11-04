// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"time"
)

// overlaySleep and overlayWait are the poll of the overlay link; tests replace the sleep.
var (
	overlaySleep = time.Sleep
	overlayWait  = 15 * time.Second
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
