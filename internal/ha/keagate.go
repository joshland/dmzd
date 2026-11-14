// SPDX-License-Identifier: GPL-2.0-only

package ha

import "fmt"

// The Kea takeover gate (Q-HA-14 option (a), Q-HA-18; R-HA-33): Kea's hot standby decides "partner down" from its own heartbeat over the
// peer URL, which rides the overlay. If only the overlay breaks, the standby would start answering beside a live active node. The guard, the
// single HA authority, holds the standby's Kea out of partner-down while it hears the peer on any native path, and lets it go the moment
// it does not.

// KeaGate is how the guard tells the local Kea to stay out of partner-down (hold true) or to decide for itself again (hold false). The
// implementation is idempotent: the guard repeats the call every tick while it is unsure it took effect.
type KeaGate interface {
	Hold(hold bool) error
}

// KeaGateWanted is the verdict for one round of observations: hold the local Kea out of partner-down when this node is not the active one,
// there is DHCP, and the peer is heard on a native path (the HA ping or a link-local path), because then a silent overlay means "unreachable",
// never "dead" (R-HA-33). The active node never holds its own Kea, and a dead peer (no native path answers) releases the gate at once:
// going down is never delayed (R-HA-25, the same rule as the damper's), nobody may stay dark.
func KeaGateWanted(hasDHCP bool, o Obs) bool {
	if !hasDHCP || o.VRRP == "MASTER" {
		return false
	}
	return o.HAPing || o.llUp() || o.Peer != nil
}

// GateRetry is the back-off, in seconds, before the same failed gate verdict is tried again (a gate failure is logged once per message, not every tick).
const GateRetry = 30

// gateKea drives the gate for this tick: the verdict is applied on a change and repeated, after GateRetry seconds, while the last call failed. The call
// runs in the background (Spawn) and one at a time: a Kea that answers slowly or not at all never delays the tick, so the machine's timing (the pivot,
// R-HA-25 rule 1) never depends on the gate. A verdict that differs from the failed one is tried at once.
func (g *Guard) gateKea(o Obs) {
	now := g.Clock.Now()
	g.mu.Lock()
	gate, has := g.KeaGate, g.cfg.HasDHCP && !g.cfg.KeaNative
	want, applied, known := KeaGateWanted(has, o), g.gateHeld, g.gateKnown
	if gate == nil || (known && applied == want) || g.gateBusy || (g.gateFailed && g.gateFailWant == want && now < g.gateRetryAt) {
		g.mu.Unlock()
		return
	}
	g.gateBusy = true
	g.mu.Unlock()
	g.Spawn(func() {
		err := gate.Hold(want)
		g.mu.Lock()
		defer g.mu.Unlock()
		g.gateBusy = false
		if err != nil {
			g.gateKnown, g.gateFailed, g.gateFailWant, g.gateRetryAt = false, true, want, g.Clock.Now()+GateRetry
			if msg := err.Error(); msg != g.gateFailMsg {
				g.gateFailMsg = msg
				g.machine.log("kea gate: cannot " + gateVerb(want) + " Kea: " + msg + " (retrying every " + fmt.Sprint(GateRetry) + " s)")
			}
			return
		}
		g.gateFailed, g.gateFailMsg = false, ""
		g.gateHeld, g.gateKnown = want, true
		if want {
			g.machine.log("kea gate: the peer is heard on a native path, Kea is held out of partner-down")
		} else {
			g.machine.log("kea gate: released, Kea decides for itself again")
		}
	})
}

func gateVerb(hold bool) string {
	if hold {
		return "hold"
	}
	return "release"
}
