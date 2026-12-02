// SPDX-License-Identifier: GPL-2.0-only

package ha

// LeaseView is what the guard's lease hook (internal/haguardd, only in a pair with ha.witness_lease) tells the machine every tick (contract ha-lease 9.2 and 9.3). A nil Obs.Lease is
// no witness: the machine behaves exactly as before.
type LeaseView struct {
	// Fence is non-empty on the holder when the lease says it must stop using the WAN (the reason): the machine holds the node (phase fenced) until it is empty again.
	Fence string
	// Hold is non-empty on a standby that must stay held for now (no witness grant, or failover blocked): the reason. The hold is an overlay: the machine's own phase and its
	// takeback rules are not touched, only the hold file keepalived tracks.
	Hold string
	// StatusJSON is the `witness` object of the status (lease.StatusDoc as JSON); "" leaves it out.
	StatusJSON string
}

// HoldNow is the hold written to the file keepalived tracks: the machine's own hold, or the lease overlay's.
func (m *Machine) HoldNow() bool { return m.Hold || m.LeaseHeld != "" }

// ReasonNow is the reason shown with HoldNow.
func (m *Machine) ReasonNow() string {
	if !m.Hold && m.LeaseHeld != "" {
		return "failover blocked: " + m.LeaseHeld
	}
	return m.Reason
}

// applyLease is the machine's part of the lease (contract 9.2, 9.3): a holder that the lease fences goes to phase fenced (hold true: keepalived goes BACKUP and the shared device
// goes); the fence ends in a fresh listen phase. A standby whose lease says Hold is held by the overlay while its phase stays ready, so takeback and handover work as before.
func (m *Machine) applyLease(now float64, o Obs) {
	lv := o.Lease
	if lv == nil {
		m.LeaseHeld = ""
		return
	}
	if m.LeaseForced { // force-up (contract 9.6): no overlay, no fence, until the admin says otherwise
		m.LeaseHeld = ""
		return
	}
	switch {
	case lv.Fence != "" && o.VRRP == "MASTER" && m.Phase == PhaseReady && !m.Hold:
		m.goTo(now, PhaseFenced, true, "fenced: "+lv.Fence)
		m.Syncing = ""
	case m.Phase == PhaseFenced && lv.Fence == "":
		m.goTo(now, PhaseListen, true, "the fence is over: listening for the peer again")
		m.T0, m.Best = now, "dead"
	}
	held := ""
	if lv.Hold != "" && o.VRRP != "MASTER" && m.Phase == PhaseReady && !m.Hold {
		held = lv.Hold
	}
	if held != m.LeaseHeld {
		if held != "" {
			m.log("failover blocked: " + held)
		} else {
			m.log("the lease lets this node become active")
		}
		m.LeaseHeld = held
	}
}
