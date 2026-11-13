// SPDX-License-Identifier: GPL-2.0-only

package ha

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

// gateKea drives the gate for this tick: the verdict is applied on a change and repeated while the last call failed.
func (g *Guard) gateKea(o Obs) {
	g.mu.Lock()
	gate, has := g.KeaGate, g.cfg.HasDHCP && !g.cfg.KeaNative
	want, applied, known := KeaGateWanted(has, o), g.gateHeld, g.gateKnown
	g.mu.Unlock()
	if gate == nil || (known && applied == want) {
		return
	}
	err := gate.Hold(want)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.gateKnown = false
		g.machine.log("kea gate: cannot " + gateVerb(want) + " Kea: " + err.Error())
		return
	}
	g.gateHeld, g.gateKnown = want, true
	if want {
		g.machine.log("kea gate: the peer is heard on a native path, Kea is held out of partner-down")
	} else {
		g.machine.log("kea gate: released, Kea decides for itself again")
	}
}

func gateVerb(hold bool) string {
	if hold {
		return "hold"
	}
	return "release"
}
