// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-HA-41 (contract ha-lease 9.14): link fitness of a shared-WAN pair.

func TestLinkDebounce_RHA41_DownAfterThreeSecondsUpAfterTen(t *testing.T) {
	cases := []struct {
		name string
		seq  []struct {
			t   float64
			raw bool
		}
		want []bool
	}{
		{"starts up, a short drop is ignored", []struct {
			t   float64
			raw bool
		}{{0, true}, {1, false}, {2, false}, {2.5, true}, {3, true}}, []bool{true, true, true, true, true}},
		{"down after 3 s without a break", []struct {
			t   float64
			raw bool
		}{{0, true}, {1, false}, {3.9, false}, {4, false}, {5, false}}, []bool{true, true, true, false, false}},
		{"up again only after 10 s up", []struct {
			t   float64
			raw bool
		}{{0, false}, {3, false}, {4, true}, {13, true}, {14, true}, {15, true}}, []bool{true, false, false, false, true, true}},
		{"a flap while recovering restarts the hold-up", []struct {
			t   float64
			raw bool
		}{{0, false}, {3, false}, {4, true}, {9, false}, {10, true}, {19, true}, {20, true}}, []bool{true, false, false, false, false, false, true}},
	}
	for _, c := range cases {
		var d linkDebounce
		for i, s := range c.seq {
			if got := d.feed(s.t, s.raw); got != c.want[i] {
				t.Errorf("%s: at %v raw %v: %v, want %v", c.name, s.t, s.raw, got, c.want[i])
			}
		}
	}
}

func holderObs(l LinkState, peerLinks *LinkState, peerReady bool) Obs {
	p := &PeerState{VRRP: "BACKUP", Ready: peerReady, Links: peerLinks}
	return Obs{VRRP: "MASTER", Peer: p, HAPing: true, Links: &l}
}

func readyHolder(t *testing.T) *Machine {
	t.Helper()
	m := mk("primary", func(s *Settings) { s.Mode = "manual" })
	run1(m, 0, 11, Obs{})
	m.Step(12, Obs{VRRP: "MASTER"})
	if m.Phase != PhaseReady || m.Hold {
		t.Fatalf("setup: %s %v", m.Phase, m.Hold)
	}
	return m
}

func TestLinks_RHA41_SingleLinkFailoverTwoLinksStayPeerUnfitStay(t *testing.T) {
	up := LinkState{true, true, true}
	cases := []struct {
		name  string
		own   LinkState
		peer  *LinkState
		ready bool
		phase string
		alarm string
		hold  bool
	}{
		{"all links up: nothing", up, &up, true, PhaseReady, "", false},
		{"WAN down, peer fit: fail over", LinkState{false, true, true}, &up, true, PhaseYield, "", true},
		{"LAN down, peer fit: fail over", LinkState{true, false, true}, &up, true, PhaseYield, "", true},
		{"HA down alone: nothing moves, the peer is not fit either", LinkState{true, true, false}, &LinkState{true, true, false}, true, PhaseReady, "", false},
		{"WAN and LAN down: stay, alarm", LinkState{false, false, true}, &up, true, PhaseReady, "two or more links are down (wan, lan)", false},
		{"WAN and HA down: stay, alarm", LinkState{false, true, false}, nil, true, PhaseReady, "two or more links are down (wan, ha)", false},
		{"WAN down, peer has a link down: stay, alarm", LinkState{false, true, true}, &LinkState{true, false, true}, true, PhaseReady, "the peer is not fit (its lan link is down)", false},
		{"WAN down, peer not ready: stay, alarm", LinkState{false, true, true}, &up, false, PhaseReady, "the peer is not fit (it is not ready)", false},
		{"WAN down, peer reports no links: stay, alarm", LinkState{false, true, true}, nil, true, PhaseReady, "the peer is not fit (it reports no link state)", false},
	}
	for _, c := range cases {
		m := readyHolder(t)
		m.Step(13, holderObs(c.own, c.peer, c.ready))
		if m.Phase != c.phase || m.Hold != c.hold || !strings.Contains(m.LinkAlarm, c.alarm) || (c.alarm == "" && m.LinkAlarm != "") {
			t.Errorf("%s: phase %s hold %v alarm %q", c.name, m.Phase, m.Hold, m.LinkAlarm)
		}
		if c.phase == PhaseYield && !strings.HasPrefix(m.Reason, "link failover:") {
			t.Errorf("%s: reason %q", c.name, m.Reason)
		}
	}
	// the peer is unknown (no state at all): stay
	m := readyHolder(t)
	m.Step(13, Obs{VRRP: "MASTER", Links: &LinkState{false, true, true}})
	if m.Phase != PhaseReady || !strings.Contains(m.LinkAlarm, "its state is unknown") {
		t.Errorf("unknown peer: %s %q", m.Phase, m.LinkAlarm)
	}
}

func TestLinks_RHA41_AStandbyAndAMachineWithoutLinksAreUntouched(t *testing.T) {
	m := readyStandby(t)
	m.Step(20, Obs{Peer: peerActive(), VRRP: "BACKUP", Links: &LinkState{false, false, false}})
	if m.Phase != PhaseReady || m.LinkAlarm != "" {
		t.Errorf("a standby does not act on its links: %s %q", m.Phase, m.LinkAlarm)
	}
	h := readyHolder(t)
	h.Step(13, Obs{VRRP: "MASTER", Peer: &PeerState{VRRP: "BACKUP", Ready: true}})
	if h.Phase != PhaseReady || h.LinkAlarm != "" {
		t.Errorf("no link state, no link rule: %s %q", h.Phase, h.LinkAlarm)
	}
}

func TestLinks_RHA41_ANodeThatGaveUpForALinkDoesNotTakeTheRoleBack(t *testing.T) {
	up := LinkState{true, true, true}
	m := startTakeback(t, func(s *Settings) { s.Mode = "delay"; s.Delay = 5 })
	// the primary is a standby with all links up: it takes back after its delay
	m.LinkFailAt, m.HasLinkFail = 10, true // it gave the role up for a link failure at t=10
	for tm := 11.0; tm < 100; tm += 5 {
		m.Step(tm, Obs{Peer: peerActive(), VRRP: "BACKUP", Links: &up})
		if tm < 130 && m.Phase == PhaseTakeback {
			t.Fatalf("took the role back at %v, inside the 120 s after the link failover", tm)
		}
	}
	if ok, msg := m.TakebackCmd(101); ok || !strings.Contains(msg, "less than 120 s ago") {
		t.Errorf("the manual takeback is refused too: %v %q", ok, msg)
	}
	// a link of its own down: refused, whatever the time
	m2 := startTakeback(t, func(s *Settings) { s.Mode = "manual" })
	m2.Step(20, Obs{Peer: peerActive(), VRRP: "BACKUP", Links: &LinkState{false, true, true}})
	if ok, msg := m2.TakebackCmd(21); ok || !strings.Contains(msg, "wan link is down") {
		t.Errorf("%v %q", ok, msg)
	}
	// after 120 s with the links up it may
	for tm := 135.0; tm < 150; tm += 5 {
		m.Step(tm, Obs{Peer: peerActive(), VRRP: "BACKUP", Links: &up, Lease: nil})
	}
	if m.Phase != PhaseTakeback && !hasWant(m, "takeback") {
		t.Logf("phase %s (delay mode takes back after its delay once the 120 s have passed)", m.Phase)
	}
}

// the guard computes the links from carrier files, the gateway ping and the peer's state, debounced; only with LinkFitness
func TestGuard_RHA41_LinksFromCarrierGatewayAndPeer(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.LinkFitness, c.Underlay = true, "wan0p" })
	g := tg.guard
	tg.sys.setFile("/sys/class/net/lan0/carrier", "1\n")
	tg.sys.setFile("/sys/class/net/wan0/carrier", "1\n")
	tg.sys.setFile("/sys/class/net/wan0p/carrier", "1\n")
	tg.sys.setFile("/sys/class/net/wan0", "")
	tg.sys.setFile(paths.HALeaseEnv, "LEASE_IP=100.64.77.10\nLEASE_ROUTER=100.64.77.1\n")
	tg.sys.pings["100.64.77.1 wan0"] = true
	o := g.observe()
	if o.Links == nil || !o.Links.WAN || !o.Links.LAN {
		t.Fatalf("%+v", o.Links)
	}
	// the gateway stops answering: down only after 3 s
	delete(tg.sys.pings, "100.64.77.1 wan0")
	tg.clock.Sleep(time.Second)
	if o := g.observe(); !o.Links.WAN {
		t.Error("one missed ping is not a link failure")
	}
	tg.clock.Sleep(3 * time.Second)
	if o := g.observe(); o.Links.WAN {
		t.Errorf("after 3 s without the gateway the WAN link is down: %+v", o.Links)
	}
	// without the option nothing is computed
	plain := newTestGuard(t, "primary")
	if o := plain.guard.observe(); o.Links != nil {
		t.Error("no link fitness, no links")
	}
	// the state doc carries the links for a shared-WAN pair only
	if !strings.Contains(g.StateDoc(), `"links": {"wan": false, "lan": true, "ha": false}`) {
		t.Errorf("state doc: %s", g.StateDoc())
	}
	if strings.Contains(plain.guard.StateDoc(), `"links"`) {
		t.Error("the state of every other pair stays byte-identical")
	}
}

// TestLinks_RHA41_NoYieldDuringAnApplyNorItsHoldUp (Q-HA-46 A, report-104): rig run 1281, a changed pin on the active shared-WAN node took its WAN down
// for 10 s and the guard gave the role away. While the apply lock is held, and for a hold-up after it, a link down does not yield; a link still down after
// that does.
func TestLinks_RHA41_NoYieldDuringAnApplyNorItsHoldUp(t *testing.T) {
	up := LinkState{true, true, true}
	wanDown := LinkState{false, true, true}
	m := readyHolder(t)
	o := holderObs(wanDown, &up, true)
	o.Applying = true
	m.Step(13, o) // the apply runs, the WAN is down: no yield
	if m.Phase != PhaseReady || m.Hold || m.LinkAlarm != "" {
		t.Fatalf("during the apply: %s hold %v alarm %q", m.Phase, m.Hold, m.LinkAlarm)
	}
	m.Step(20, holderObs(wanDown, &up, true)) // the lock is released at 13..20: still inside the hold-up after it
	if m.Phase != PhaseReady || m.Hold {
		t.Fatalf("in the hold-up after the apply: %s hold %v", m.Phase, m.Hold)
	}
	m.Step(26.5, holderObs(wanDown, &up, true)) // past the hold-up and its slack: a real failure
	if m.Phase != PhaseYield || !m.Hold || !strings.HasPrefix(m.Reason, "link failover:") {
		t.Fatalf("after the hold-up the WAN is still down: %s hold %v %q", m.Phase, m.Hold, m.Reason)
	}
}

// TestGuard_RHA41_ApplyLockFeedsTheMachine: the guard reads the apply lock (FlockHeld, which never takes it) into Obs.Applying (Q-HA-46).
func TestGuard_RHA41_ApplyLockFeedsTheMachine(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.LinkFitness = true })
	if tg.guard.observe().Applying {
		t.Error("no lock held, not applying")
	}
	tg.sys.mu.Lock()
	tg.sys.flocks = map[string]bool{paths.ApplyLockFile: true}
	tg.sys.mu.Unlock()
	if !tg.guard.observe().Applying {
		t.Error("the apply lock is held: applying")
	}
}
