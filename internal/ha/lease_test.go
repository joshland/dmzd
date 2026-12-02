// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
)

// R-SW-29 (contract ha-lease 9.2, 9.3): the lease overlay of a witness pair. Without Obs.Lease nothing changes; with it a standby is held back by an overlay that leaves its
// phase, its Ready flag and the takeback rules alone, and a holder that the lease fences goes to phase fenced.
func readyStandby(t *testing.T) *Machine {
	t.Helper()
	m := startTakeback(t, func(s *Settings) { s.Mode = "manual" }) // the primary, synced, ready, VRRP BACKUP, the peer active
	if m.Phase != PhaseReady || m.HoldNow() {
		t.Fatalf("phase %s hold %v", m.Phase, m.HoldNow())
	}
	return m
}

func TestLease_RSW29_NoLeaseHookIsTodaysMachine(t *testing.T) {
	m := readyStandby(t)
	m.Step(20, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.HoldNow() || m.LeaseHeld != "" || m.ReasonNow() != m.Reason || m.Status(20).Hold != m.Hold {
		t.Errorf("without a lease hook nothing changes: held %q", m.LeaseHeld)
	}
}

func TestLease_RSW29_StandbyOverlayHoldsWithoutChangingThePhase(t *testing.T) {
	m := readyStandby(t)
	obs := func(hold string) Obs {
		return Obs{Peer: peerActive(), VRRP: "BACKUP", Lease: &LeaseView{Hold: hold}}
	}
	m.Step(20, obs("witness unreachable"))
	st := m.Status(20)
	if !m.HoldNow() || m.Phase != PhaseReady || !st.Hold || st.Reason != "failover blocked: witness unreachable" || !m.Ready() {
		t.Fatalf("overlay: hold %v phase %s reason %q ready %v", m.HoldNow(), m.Phase, st.Reason, m.Ready())
	}
	if m.Hold {
		t.Error("the machine's own hold is not the overlay's")
	}
	// takeback and the handover rules still work from a ready, overlay-held standby: the peer is told to release
	if ok, msg := m.TakebackCmd(21); !ok || !strings.Contains(msg, "asked to release") {
		t.Errorf("takeback from a held standby: %v %q", ok, msg)
	}
	m.Step(22, obs("witness unreachable"))
	// the lease lets the node become active: the overlay lifts and the events say so
	m.Step(23, obs(""))
	if m.HoldNow() || m.LeaseHeld != "" {
		t.Errorf("the overlay must lift: %v %q", m.HoldNow(), m.LeaseHeld)
	}
	var said bool
	for _, e := range m.Events {
		if strings.Contains(e, "failover blocked: witness unreachable") || strings.Contains(e, "the lease lets this node become active") {
			said = true
		}
	}
	if !said {
		t.Errorf("events %v", m.Events)
	}
	// a MASTER is never held by the standby overlay
	m.Step(24, Obs{Peer: peer("FAULT", false), VRRP: "MASTER", Lease: &LeaseView{Hold: "x"}})
	if m.LeaseHeld != "" {
		t.Error("a holder is not held by the standby overlay")
	}
}

func TestLease_RSW29_FenceHoldsTheHolderAndEndsInAFreshListen(t *testing.T) {
	m := mk("primary", func(s *Settings) { s.Mode = "manual" })
	run1(m, 0, 11, Obs{}) // alone: released after the listen
	m.Step(12, Obs{VRRP: "MASTER"})
	if m.Phase != PhaseReady || m.Hold {
		t.Fatalf("setup: %s %v", m.Phase, m.Hold)
	}
	fence := func(why string) Obs { return Obs{VRRP: "MASTER", Lease: &LeaseView{Fence: why}} }
	m.Step(13, fence("no witness lease, witness and peer silent: assumed cut off, fenced"))
	if m.Phase != PhaseFenced || !m.HoldNow() || !strings.HasPrefix(m.Reason, "fenced: no witness lease") {
		t.Fatalf("phase %s hold %v reason %q", m.Phase, m.HoldNow(), m.Reason)
	}
	m.Step(14, Obs{VRRP: "BACKUP", Lease: &LeaseView{Fence: "x"}})
	if m.Phase != PhaseFenced {
		t.Errorf("the fence holds while the lease says so: %s", m.Phase)
	}
	m.Step(15, Obs{VRRP: "BACKUP", Lease: &LeaseView{}}) // the lease no longer fences it
	if m.Phase != PhaseListen || !m.HoldNow() {
		t.Errorf("the fence ends in a fresh listen phase, still held: %s %v", m.Phase, m.HoldNow())
	}
	// force-up on a fenced node: the lease is ignored until the admin says otherwise
	m.Step(16, fence("again"))
	if m.Phase == PhaseFenced {
		t.Fatal("a listening node is not fenced")
	}
	m2 := mk("primary", func(s *Settings) { s.Mode = "manual" })
	run1(m2, 0, 11, Obs{})
	m2.Step(12, Obs{VRRP: "MASTER"})
	m2.Step(13, fence("cut off"))
	if m2.Phase != PhaseFenced {
		t.Fatal(m2.Phase)
	}
	if ok, msg := m2.ForceCmd(14, "alice"); !ok || !strings.Contains(msg, "ignores the lease") {
		t.Fatalf("force on a fenced node: %v %q", ok, msg)
	}
	if m2.Phase != PhaseReady || m2.HoldNow() || !m2.LeaseForced {
		t.Errorf("forced: phase %s hold %v forced %v", m2.Phase, m2.HoldNow(), m2.LeaseForced)
	}
	m2.Step(15, fence("cut off"))
	if m2.Phase == PhaseFenced || m2.HoldNow() {
		t.Error("a forced node is not fenced again")
	}
}

func TestLease_RSW29_ForceTakeoverClearsTheStandbyOverlay(t *testing.T) {
	m := readyStandby(t)
	m.Step(20, Obs{Peer: nil, VRRP: "BACKUP", Lease: &LeaseView{Hold: "witness unreachable"}}) // the peer is silent on every path, the witness down: blocked
	if m.LeaseHeld == "" {
		t.Fatal("no overlay")
	}
	if ok, msg := m.ForceCmd(21, "alice"); !ok || !strings.Contains(msg, "ignores the lease") {
		t.Fatalf("%v %q", ok, msg)
	}
	m.Step(22, Obs{Peer: nil, VRRP: "BACKUP", Lease: &LeaseView{Hold: "witness unreachable"}})
	if m.HoldNow() {
		t.Error("the admin's force-up lifts the overlay")
	}
}

func TestLease_RSW29_StatusJSONHasTheWitnessObjectOnlyWithAHook(t *testing.T) {
	tg := newTestGuard(t, "primary")
	g := tg.guard
	plain := g.StatusJSON(Obs{VRRP: "BACKUP"}, 100)
	if strings.Contains(plain, `"witness"`) {
		t.Error("no hook, no witness object: the status stays byte for byte")
	}
	with := g.StatusJSON(Obs{VRRP: "BACKUP", Lease: &LeaseView{StatusJSON: `{"state": "operational"}`}}, 100)
	if !strings.Contains(with, `"witness": {"state": "operational"}`) {
		t.Errorf("%s", with)
	}
	if without := g.StatusJSON(Obs{VRRP: "BACKUP", Lease: &LeaseView{}}, 100); strings.Contains(without, `"witness"`) {
		t.Error("an empty StatusJSON leaves the object out")
	}
}

// Bed V23 found it: a standby held by the lease overlay has keepalived in FAULT (the hold file); the machine must still see the standby it was, ready for a takeback.
func TestLease_RSW29_AnOverlayHeldStandbyIsStillReadyForATakeback(t *testing.T) {
	m := startTakeback(t, func(s *Settings) { s.Mode = "manual" })
	hold := &LeaseView{Hold: "witness unreachable"}
	m.Step(20, Obs{Peer: peerActive(), VRRP: "BACKUP", Lease: hold})
	for tm := 21.0; tm < 30; tm++ {
		m.Step(tm, Obs{Peer: peerActive(), VRRP: "FAULT", Lease: hold}) // keepalived is in FAULT because of the overlay's hold file
	}
	if !m.HoldNow() || m.Phase != PhaseReady || !m.Ready() || m.PrevVRRP != "BACKUP" {
		t.Fatalf("hold %v phase %s ready %v prev %q", m.HoldNow(), m.Phase, m.Ready(), m.PrevVRRP)
	}
	if ok, msg := m.TakebackCmd(31); !ok || !strings.Contains(msg, "asked to release") {
		t.Fatalf("takeback: %v %q", ok, msg)
	}
	m.Step(32, Obs{Peer: peerActive(), VRRP: "FAULT", Lease: hold})
	if m.Phase != PhaseTakeback || !hasWant(m, "takeback") {
		t.Errorf("the takeback must start from an overlay-held standby: phase %s want %v", m.Phase, m.Want)
	}
	// without a lease hook a FAULT is a FAULT, as before
	n := startTakeback(t, func(s *Settings) { s.Mode = "manual" })
	n.Step(20, Obs{Peer: peerActive(), VRRP: "FAULT"})
	if n.PrevVRRP != "FAULT" {
		t.Errorf("without a hook the VRRP state is untouched: %q", n.PrevVRRP)
	}
}
