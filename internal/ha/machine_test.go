// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
	"time"
)

// The scenarios of the formula's tests/test_haguard.py (11.4 and 11.5 unit tests), driven with an injected clock and observations.

func gmt(t float64) time.Time { return time.Unix(int64(t), 0).UTC() }

func peer(vrrp string, ready bool) *PeerState { return &PeerState{VRRP: vrrp, Ready: ready} }

var (
	peerActive  = func() *PeerState { return peer("MASTER", true) }
	peerStandby = func() *PeerState { return peer("BACKUP", true) }
)

func settings(role string, mod ...func(*Settings)) Settings {
	s := Settings{Role: role, Mode: "delay", Delay: 300, Max: 3, Period: 3600}
	for _, f := range mod {
		f(&s)
	}
	return s
}

func mk(role string, mod ...func(*Settings)) *Machine {
	return NewMachine(0, settings(role, mod...), gmt, false)
}

func mkAt(t0 float64, role string, mod ...func(*Settings)) *Machine {
	return NewMachine(t0, settings(role, mod...), gmt, false)
}

func witness(s *Settings) { s.Witness = true }

func boolp(b bool) *bool { return &b }

// run steps the machine from t0 to t1 inclusive with a constant observation.
func run(m *Machine, t0, t1, step float64, o Obs) *Machine {
	for t := t0; t <= t1+1e-9; t += step {
		m.Step(t, o)
	}
	return m
}

func run1(m *Machine, t0, t1 float64, o Obs) *Machine { return run(m, t0, t1, 1, o) }

func at(t *testing.T, m *Machine, phase string, hold bool, msg ...string) {
	t.Helper()
	if m.Phase != phase || m.Hold != hold {
		t.Fatalf("%v: phase %q hold %v, want %q %v (reason %q)", msg, m.Phase, m.Hold, phase, hold, m.Reason)
	}
}

func hasWant(m *Machine, w string) bool {
	for _, x := range m.Want {
		if x == w {
			return true
		}
	}
	return false
}

func TestStartup_RSW5_EveryStartIsHeld(t *testing.T) {
	m := mk("primary")
	if !m.Hold {
		t.Fatal("R-SW-5: held before anything is observed")
	}
	run1(m, 0, 2.9, Obs{Peer: peerStandby()})
	at(t, m, "listen", true)
}

func TestStartup_ListenKeepsTheBestEvidenceSeen(t *testing.T) {
	m := mk("primary")
	m.Step(0, Obs{Peer: peerActive()})
	m.Step(1, Obs{})
	m.Step(3, Obs{}) // the peer is silent at the end of the window but was seen active
	at(t, m, "sync", true)
	if !hasWant(m, "sync_start") {
		t.Fatal("no sync_start")
	}
}

func TestStartup_PeerActiveSyncsThenReleases(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		m := mk(role)
		run1(m, 0, 3, Obs{Peer: peerActive()})
		at(t, m, "sync", true, role)
		run1(m, 4, 8, Obs{Peer: peerActive()})
		if m.Syncing != "conntrack, lease" {
			t.Fatalf("%s syncing %q", role, m.Syncing)
		}
		run1(m, 9, 9, Obs{Peer: peerActive(), CTDone: true})
		if m.Syncing != "lease" {
			t.Fatalf("%s syncing %q", role, m.Syncing)
		}
		run1(m, 10, 10, Obs{Peer: peerActive(), CTDone: true, LeaseDone: true, VRRP: "BACKUP"})
		at(t, m, "ready", false, role)
	}
}

func TestStartup_SyncWaitsForKea(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{Peer: peerActive()})
	done := Obs{Peer: peerActive(), CTDone: true, LeaseDone: true}
	for _, c := range []struct {
		t    float64
		kea  string
		hold bool
	}{{20, "waiting", true}, {21, "syncing", true}, {22, KeaUnreadable, true}, {23, "hot-standby", false}} {
		o := done
		o.Kea = c.kea
		if c.t == 20 {
			run1(m, 4, 20, o)
			if m.Syncing != "kea" {
				t.Fatalf("syncing %q", m.Syncing)
			}
		} else {
			run1(m, c.t, c.t, o)
		}
		if m.Hold != c.hold {
			t.Fatalf("kea %q at %v: hold %v", c.kea, c.t, m.Hold)
		}
	}
}

func TestStartup_SyncIsBounded(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{Peer: peerActive()})
	run1(m, 4, 62, Obs{Peer: peerActive()}) // 3 + 60 = 63
	at(t, m, "sync", true)
	run1(m, 63, 63, Obs{Peer: peerActive()})
	if m.Hold || !strings.Contains(m.Reason, "sync bound") {
		t.Fatalf("hold %v reason %q", m.Hold, m.Reason)
	}
}

func TestStartup_BothStartingPrimaryReleasesAtOnce(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{Peer: peerStandby()})
	at(t, m, "ready", false)
}

func TestStartup_BothStartingSecondaryWaitsForThePrimary(t *testing.T) {
	m := mk("secondary")
	run1(m, 0, 3, Obs{Peer: peer("", false)})
	at(t, m, "wait_primary", true)
	run1(m, 4, 12, Obs{Peer: peer("BACKUP", false)})
	if !m.Hold {
		t.Fatal("released early")
	}
	run1(m, 13, 13, Obs{Peer: peer("BACKUP", false)}) // 3 + 10
	at(t, m, "ready", false)
}

func TestStartup_SecondarySeesThePrimaryBecomeActive(t *testing.T) {
	m := mk("secondary")
	run1(m, 0, 6, Obs{Peer: peer("", false)})
	run1(m, 7, 7, Obs{Peer: peerActive()})
	at(t, m, "sync", true)
}

func TestStartup_HAPingAloneCountsAsUp(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{HAPing: true}) // the peer's guard does not answer but its kernel does
	at(t, m, "ready", false)
}

func TestStartup_LinkDownStaysHeld(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		m := mk(role)
		run1(m, 0, 3, Obs{LANPing: true})
		at(t, m, "link_down", true, role)
		if m.Reason != "ha link down, peer alive on lan" {
			t.Fatal(m.Reason)
		}
		run1(m, 4, 200, Obs{LANPing: true}) // never contests
		at(t, m, "link_down", true, role)
	}
}

func TestStartup_LinkComesBack(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 10, Obs{LANPing: true})
	run1(m, 11, 13, Obs{Peer: peerStandby(), LANPing: true})
	at(t, m, "ready", false)
	m = mk("secondary")
	run1(m, 0, 3, Obs{LANPing: true})
	run1(m, 4, 13, Obs{Peer: peerActive(), LANPing: true})
	if m.Phase != "sync" {
		t.Fatal(m.Phase)
	}
}

func TestStartup_LinkDownLooksAgainEvery2s(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{LANPing: true})
	m.Step(4, Obs{Peer: peerStandby()})
	if m.Phase != "link_down" {
		t.Fatal("looked at too early")
	}
	m.Step(5, Obs{Peer: peerStandby()})
	if m.Phase != "ready" {
		t.Fatal(m.Phase)
	}
}

func TestStartup_RSW7_PeerSilentNoWitnessReleases(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		m := mk(role)
		run1(m, 0, 3, Obs{})
		at(t, m, "ready", false, role)
	}
}

func TestStartup_WitnessAnswersReleases(t *testing.T) {
	m := mk("primary", witness)
	run1(m, 0, 3, Obs{WitnessPing: boolp(true)})
	at(t, m, "ready", false)
}

func TestStartup_RSW7_WitnessSilentWaits30And40(t *testing.T) {
	for _, c := range []struct {
		role string
		wait float64
	}{{"primary", 30}, {"secondary", 40}} {
		m := mk(c.role, witness)
		o := Obs{WitnessPing: boolp(false)}
		run1(m, 0, 3, o)
		at(t, m, "wait_witness", true, c.role)
		run1(m, 4, 3+c.wait-1, o)
		if !m.Hold {
			t.Fatal(c.role, "released early")
		}
		run1(m, 3+c.wait, 3+c.wait, o)
		if m.Hold {
			t.Fatal(c.role, "still held")
		}
	}
}

func TestStartup_WitnessWaitEnds(t *testing.T) {
	m := mk("secondary", witness)
	run1(m, 0, 10, Obs{WitnessPing: boolp(false)})
	run1(m, 11, 11, Obs{Peer: peerActive(), WitnessPing: boolp(false)})
	if m.Phase != "sync" {
		t.Fatal(m.Phase)
	}
	m = mk("primary", witness)
	run1(m, 0, 3, Obs{WitnessPing: boolp(false)})
	run1(m, 4, 5, Obs{WitnessPing: boolp(true)})
	at(t, m, "ready", false)
}

func TestSync_RSW8_ADeadPeerOverridesTheGate(t *testing.T) {
	m := mk("primary", witness)
	run1(m, 0, 10, Obs{Peer: peerActive()})
	if !m.Hold {
		t.Fatal("not syncing")
	}
	run1(m, 11, 11, Obs{WitnessPing: boolp(false)})
	at(t, m, "ready", false)
	if !strings.Contains(m.Reason, "R-SW-8") {
		t.Fatal(m.Reason)
	}
}

func TestSync_LinkCutDuringSyncGoesBackToHeld(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{Peer: peerActive()})
	run1(m, 4, 5, Obs{LANPing: true})
	at(t, m, "link_down", true)
}

func TestSync_PeerNoLongerActiveEndsTheSync(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 3, Obs{Peer: peerActive()})
	run1(m, 4, 4, Obs{Peer: peerStandby()})
	at(t, m, "ready", false)
}

func readyMachine(t *testing.T, role string, mod ...func(*Settings)) *Machine {
	m := mk(role, mod...)
	run1(m, 0, 3, Obs{})
	if m.Hold {
		t.Fatal("held")
	}
	return m
}

func TestRuntime_RSW9_AStandbyNeverBecomesActiveBesideALivePeer(t *testing.T) {
	m := readyMachine(t, "secondary")
	run1(m, 4, 10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	at(t, m, "ready", false)
	run1(m, 11, 12, Obs{LANPing: true, VRRP: "BACKUP"})
	at(t, m, "link_down", true)
	if m.Reason != "ha link down, peer alive on lan" {
		t.Fatal(m.Reason)
	}
}

func TestRuntime_TheHolderKeepsTheWAN(t *testing.T) {
	m := readyMachine(t, "secondary")
	run1(m, 4, 30, Obs{LANPing: true, VRRP: "MASTER"})
	at(t, m, "ready", false)
}

func TestRuntime_ADeadPeerIsTakenOverWithoutAHold(t *testing.T) {
	m := readyMachine(t, "secondary")
	run1(m, 4, 30, Obs{VRRP: "BACKUP"})
	if m.Hold {
		t.Fatal("held")
	}
}

func TestRuntime_ReadySinceRestarts(t *testing.T) {
	m := readyMachine(t, "secondary")
	run1(m, 4, 10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if !m.HasReady || m.ReadySince != 4 {
		t.Fatalf("ready_since %v", m.ReadySince)
	}
	run1(m, 11, 11, Obs{Peer: peerActive(), VRRP: "FAULT"})
	if m.HasReady {
		t.Fatal("ready after FAULT")
	}
	run1(m, 12, 12, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.ReadySince != 12 {
		t.Fatal(m.ReadySince)
	}
	run1(m, 13, 13, Obs{VRRP: "MASTER"})
	run1(m, 14, 14, Obs{VRRP: "BACKUP"})
	if m.ReadySince != 14 {
		t.Fatal(m.ReadySince)
	}
}

func standbyPrimary(m *Machine, t0, t1, step float64) *Machine {
	return run(m, t0, t1, step, Obs{VRRP: "BACKUP", Peer: peerActive()})
}

func lost(m *Machine, t float64) { m.Step(t, Obs{Peer: peerActive(), VRRP: "BACKUP"}) }

func won(m *Machine, t float64, v string) { m.Step(t, Obs{Peer: peer("FAULT", false), VRRP: v}) }

func startTakeback(t *testing.T, mod ...func(*Settings)) *Machine {
	m := mk("primary", mod...)
	run1(m, 0, 3, Obs{Peer: peerActive()})
	run1(m, 4, 8, Obs{Peer: peerActive(), CTDone: true, LeaseDone: true, VRRP: "BACKUP"}) // synced and released: ready from here
	if m.Hold {
		t.Fatal("held")
	}
	return m
}

func delay60(s *Settings) { s.Mode, s.Delay = "delay", 60 }

func TestTakebackDelay_RSW10_NotBeforeTheDelayThenOnce(t *testing.T) {
	m := startTakeback(t, delay60)
	rs := m.ReadySince
	standbyPrimary(m, 9, rs+59, 1)
	if m.Phase == "takeback" {
		t.Fatal("too early")
	}
	standbyPrimary(m, rs+60, rs+60, 1)
	if m.Phase != "takeback" || !hasWant(m, "takeback") {
		t.Fatal(m.Phase, m.Want)
	}
	m.Step(rs+61, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if hasWant(m, "takeback") {
		t.Fatal("asked twice")
	}
	won(m, rs+62, "MASTER")
	if m.Phase != "ready" || !m.HasTBMaster {
		t.Fatal(m.Phase)
	}
}

func TestTakebackDelay_NeedsAnUninterruptedReady(t *testing.T) {
	m := startTakeback(t, delay60)
	rs := m.ReadySince
	standbyPrimary(m, 9, rs+50, 1)
	run1(m, rs+51, rs+51, Obs{Peer: peerActive(), VRRP: "FAULT"})
	standbyPrimary(m, rs+52, rs+52+58, 1)
	if m.Phase == "takeback" {
		t.Fatal("too early")
	}
	standbyPrimary(m, rs+52+59, rs+52+61, 1)
	if m.Phase != "takeback" {
		t.Fatal(m.Phase)
	}
}

func TestTakebackDelay_OnlyWhenThePeerHoldsTheWAN(t *testing.T) {
	m := startTakeback(t, delay60)
	run1(m, 9, 500, Obs{VRRP: "BACKUP", Peer: peerStandby()})
	if m.Phase == "takeback" {
		t.Fatal("took back from nobody")
	}
}

func TestTakebackDelay_TheSecondaryNeverTakesBack(t *testing.T) {
	m := mk("secondary", func(s *Settings) { s.Delay = 30 })
	run1(m, 0, 3, Obs{Peer: peerActive()})
	run1(m, 4, 9, Obs{Peer: peerActive(), CTDone: true, LeaseDone: true, VRRP: "BACKUP"})
	standbyPrimary(m, 10, 1000, 1)
	if m.Phase == "takeback" {
		t.Fatal("secondary took back")
	}
}

func TestTakebackDelay_ADoesNotCompleteDoublesTheDelay(t *testing.T) {
	m := startTakeback(t, delay60)
	rs := m.ReadySince
	standbyPrimary(m, 9, rs+60, 1)
	at(t, m, "takeback", false)
	run1(m, rs+61, rs+60+TakebackBound, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.Phase != "ready" || m.TBFailed != 1 || m.EffectiveDelay() != 120 {
		t.Fatalf("%s failed %d delay %d", m.Phase, m.TBFailed, m.EffectiveDelay())
	}
}

func TestTakebackDelay_LosingTheWANAgainDoublesAndAStableOneResets(t *testing.T) {
	m := startTakeback(t, delay60)
	rs := m.ReadySince
	standbyPrimary(m, 9, rs+60, 1)
	won(m, rs+61, "MASTER")
	m.Step(rs+70, Obs{Peer: peer("BACKUP", false), VRRP: "MASTER"})
	lost(m, rs+71) // lost within the 60 s
	if m.TBFailed != 1 || m.EffectiveDelay() != 120 {
		t.Fatal(m.TBFailed, m.EffectiveDelay())
	}
	t2 := m.ReadySince
	standbyPrimary(m, rs+72, t2+119, 1)
	if m.Phase == "takeback" {
		t.Fatal("too early")
	}
	standbyPrimary(m, t2+120, t2+120, 1)
	if m.Phase != "takeback" {
		t.Fatal(m.Phase)
	}
	won(m, t2+121, "MASTER")
	m.Step(t2+121+119, Obs{Peer: peer("BACKUP", false), VRRP: "MASTER"})
	if m.TBFailed != 1 {
		t.Fatal(m.TBFailed)
	}
	m.Step(t2+121+120, Obs{Peer: peer("BACKUP", false), VRRP: "MASTER"}) // held for the doubled delay
	if m.TBFailed != 0 {
		t.Fatal(m.TBFailed)
	}
}

func TestEffectiveDelayIsCapped(t *testing.T) {
	m := mk("primary", func(s *Settings) { s.Delay = 300 })
	for _, c := range []struct{ failed, want int }{{0, 300}, {1, 600}, {3, 2400}, {9, 86400}, {400, 86400}} {
		m.TBFailed = c.failed
		if got := m.EffectiveDelay(); got != c.want {
			t.Errorf("failed %d: %d, want %d", c.failed, got, c.want)
		}
	}
}

func cycle(m *Machine, t float64) float64 {
	for m.Phase != "takeback" && t < 100000 {
		lost(m, t)
		t++
	}
	won(m, t, "MASTER")
	lost(m, t+1)
	return t + 2
}

func TestTakebackLimit_RSW10_StopsAutomaticTakebackUntilReset(t *testing.T) {
	flap := func(max int) func(*Settings) {
		return func(s *Settings) { s.Mode, s.Delay, s.Max, s.Period = "delay", 30, max, 100000 }
	}
	m := startTakeback(t, flap(2))
	tm := 9.0
	for range 2 {
		tm = cycle(m, tm)
	}
	if len(m.TBTimes) != 2 || m.TBBlocked != "" {
		t.Fatal(m.TBTimes, m.TBBlocked)
	}
	standbyPrimary(m, tm, tm+100000, 1000)
	if m.TBBlocked == "" || !strings.Contains(m.TBBlocked, "2 takebacks") || m.Phase != "ready" {
		t.Fatalf("blocked %q phase %s", m.TBBlocked, m.Phase)
	}
	if m.Status(tm+100000).Blocked != m.TBBlocked {
		t.Fatal("status")
	}
	standbyPrimary(m, tm+200000, tm+400000, 10000) // latched until reset
	if m.Phase == "takeback" {
		t.Fatal("latch broken")
	}
	ok, msg := m.TakebackCmd(tm + 400001) // the command still works
	if !ok {
		t.Fatal(msg)
	}
	m.Step(tm+400002, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if !hasWant(m, "takeback") {
		t.Fatal("no takeback")
	}

	m = startTakeback(t, flap(1)) // --reset arms it again
	tm = cycle(m, 9)
	standbyPrimary(m, tm, tm+1000, 100)
	if m.TBBlocked == "" {
		t.Fatal("not blocked")
	}
	m.Reset()
	if m.TBBlocked != "" || len(m.TBTimes) != 0 {
		t.Fatal("reset")
	}
	tm += 2000
	for m.Phase != "takeback" && tm < 1_000_000 {
		standbyPrimary(m, tm, tm, 1)
		tm += 10
	}
	if m.Phase != "takeback" {
		t.Fatal("not armed again")
	}
}

func TestTakebackLimit_ThePeriodForgetsOldTakebacks(t *testing.T) {
	m := startTakeback(t, func(s *Settings) { s.Delay, s.Max, s.Period = 30, 1, 200 })
	tm := cycle(m, 9)
	if n := m.Status(tm).Takebacks; n != 1 {
		t.Fatal(n)
	}
	if n := m.Status(tm + 1000).Takebacks; n != 0 {
		t.Fatal(n)
	}
}

func manualMachine(t *testing.T) *Machine {
	return startTakeback(t, func(s *Settings) { s.Mode = "manual" })
}

func TestTakebackManual_NeverMovesOnItsOwn(t *testing.T) {
	m := manualMachine(t)
	standbyPrimary(m, 9, 100000, 100)
	at(t, m, "ready", false)
}

func TestTakebackManual_TheCommandOnThePrimary(t *testing.T) {
	m := manualMachine(t)
	standbyPrimary(m, 9, 20, 1)
	if ok, msg := m.TakebackCmd(21); !ok {
		t.Fatal(msg)
	}
	m.Step(22, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.Phase != "takeback" || !hasWant(m, "takeback") || len(m.TBTimes) != 0 {
		t.Fatal(m.Phase, m.Want, m.TBTimes) // a command is not an automatic takeback
	}
}

func TestTakebackManual_TheCommandRefusals(t *testing.T) {
	m := mk("primary", func(s *Settings) { s.Mode = "manual" })
	if ok, msg := m.TakebackCmd(1); ok || !strings.Contains(msg, "not ready") {
		t.Fatal(ok, msg)
	}
	m = manualMachine(t)
	run1(m, 9, 10, Obs{VRRP: "MASTER", Peer: peerStandby()})
	if ok, msg := m.TakebackCmd(11); !ok || msg != "this node already holds the WAN" {
		t.Fatal(ok, msg)
	}
	run1(m, 12, 13, Obs{VRRP: "BACKUP", Peer: peerStandby()})
	if ok, msg := m.TakebackCmd(14); ok || !strings.Contains(msg, "nothing to take back") {
		t.Fatal(ok, msg)
	}
}

func TestTakebackManual_TheSecondaryCases(t *testing.T) {
	for _, c := range []struct {
		name    string
		vrrp    string
		peer    *PeerState
		ok      bool
		msg     string
		phase   string
		hold    bool
		checkMs bool
	}{
		{"active, primary ready: releases", "MASTER", peer("BACKUP", true), true, "this node released the WAN: the primary takes it over", "yield", true, true},
		{"active, primary not ready: refuses", "MASTER", peer("BACKUP", false), false, "the primary is not ready (it must be a synced standby first)", "ready", false, true},
		{"standby: the primary has it", "BACKUP", peerActive(), true, "the primary already holds the WAN", "ready", false, true},
	} {
		m := mk("secondary", func(s *Settings) { s.Mode = "manual" })
		run1(m, 0, 3, Obs{})
		run1(m, 4, 10, Obs{VRRP: c.vrrp, Peer: c.peer})
		ok, msg := m.TakebackCmd(11)
		if ok != c.ok || (c.checkMs && msg != c.msg) {
			t.Errorf("%s: %v %q", c.name, ok, msg)
		}
		at(t, m, c.phase, c.hold, c.name)
	}
}

func day(h, mi, d int) float64 { return float64(86400*(200+d) + h*3600 + mi*60) }

func windowReady(t *testing.T, t0 float64, w string, mod ...func(*Settings)) *Machine {
	m := mkAt(t0, "primary", append([]func(*Settings){func(s *Settings) { s.Mode, s.Window = "window", w }}, mod...)...)
	run1(m, t0, t0+3, Obs{Peer: peerActive()})
	run1(m, t0+4, t0+8, Obs{Peer: peerActive(), CTDone: true, LeaseDone: true, VRRP: "BACKUP"})
	return m
}

func TestInWindow(t *testing.T) {
	for _, c := range []struct {
		w    string
		t    float64
		want bool
	}{
		{"03:00-04:00", day(3, 0, 0), true}, {"03:00-04:00", day(3, 59, 0), true}, {"03:00-04:00", day(4, 0, 0), false},
		{"03:00-04:00", day(2, 59, 0), false}, {"23:30-01:15", day(23, 45, 0), true}, {"23:30-01:15", day(0, 30, 1), true},
		{"23:30-01:15", day(1, 15, 1), false}, {"23:30-01:15", day(12, 0, 0), false}, {"23:30-01:15", day(23, 29, 0), false},
		{"23:30-01:15", day(23, 30, 0), true},
	} {
		if got, _ := InWindow(c.w, gmt(c.t)); got != c.want {
			t.Errorf("%s at %v: %v", c.w, c.t, got)
		}
	}
	_, a := InWindow("23:30-01:15", gmt(day(23, 45, 0)))
	_, b := InWindow("23:30-01:15", gmt(day(0, 30, 1)))
	if a != b {
		t.Error("a wrapping window is one instance")
	}
	// date.toordinal of 1970-01-01 is 719163; day 200 after it
	if _, k := InWindow("03:00-04:00", gmt(day(3, 0, 0))); k != 719163+200 {
		t.Errorf("ordinal %d", k)
	}
}

func TestTakebackWindow_MovesAtTheFirstMomentInsideOnly(t *testing.T) {
	t0 := day(1, 0, 0)
	m := windowReady(t, t0, "03:00-04:00")
	standbyPrimary(m, t0+9, day(2, 59, 0), 60)
	at(t, m, "ready", false)
	standbyPrimary(m, day(3, 0, 0), day(3, 0, 0), 1)
	if m.Phase != "takeback" || !hasWant(m, "takeback") {
		t.Fatal(m.Phase)
	}
	won(m, day(3, 1, 0), "MASTER") // lost again inside the same window: no second try in this instance
	lost(m, day(3, 2, 0))
	standbyPrimary(m, day(3, 3, 0), day(3, 59, 0), 60)
	at(t, m, "ready", false)
	standbyPrimary(m, day(3, 0, 1)-5, day(3, 0, 1), 1) // the next day's window is a new instance
	if m.Phase != "takeback" {
		t.Fatal(m.Phase)
	}
}

func TestTakebackWindow_WrappingMidnight(t *testing.T) {
	t0 := day(22, 0, 0)
	m := windowReady(t, t0, "23:30-01:15")
	standbyPrimary(m, t0+9, day(23, 29, 0), 60)
	at(t, m, "ready", false)
	standbyPrimary(m, day(23, 30, 0), day(23, 30, 0), 1)
	if m.Phase != "takeback" {
		t.Fatal(m.Phase)
	}
	won(m, day(23, 31, 0), "MASTER")
	lost(m, day(23, 40, 0))
	standbyPrimary(m, day(0, 0, 1), day(0, 59, 1), 60) // after midnight: still the same instance
	at(t, m, "ready", false)
}

func TestTakebackWindow_ReadyInsideMovesAtOnce(t *testing.T) {
	t0 := day(3, 10, 0)
	m := windowReady(t, t0, "03:00-04:00")
	standbyPrimary(m, t0+9, t0+9+MinReady, 1)
	if m.Phase != "takeback" {
		t.Fatal(m.Phase)
	}
}

func TestTakebackWindow_CountsAgainstTheFlapLimit(t *testing.T) {
	t0 := day(3, 10, 0)
	m := windowReady(t, t0, "03:00-04:00", func(s *Settings) { s.Max = 1 })
	m.TBTimes = []float64{t0 - 10}
	standbyPrimary(m, t0+9, t0+20, 1)
	if m.TBBlocked == "" {
		t.Fatal("not blocked")
	}
}

func activeSecondary() *Machine {
	m := mk("secondary")
	run1(m, 0, 3, Obs{})
	run1(m, 4, 10, Obs{VRRP: "MASTER", Peer: peer("BACKUP", true)})
	return m
}

func TestYield_ReleaseRequestOnTheHolder(t *testing.T) {
	m := activeSecondary()
	if ok, why := m.OnReleaseRequest(11); !ok || why != "released" {
		t.Fatal(ok, why)
	}
	at(t, m, "yield", true) // FAULT: priority-0 advert, VIP removed, wan0 deleted
}

func TestYield_HoldClears(t *testing.T) {
	for _, c := range []struct {
		name string
		last Obs
		want string
	}{
		{"the peer is active", Obs{VRRP: "FAULT", Peer: peerActive()}, "the peer is active"},
		{"10 s anyway", Obs{VRRP: "FAULT", Peer: peer("BACKUP", false)}, "10 s"},
	} {
		m := activeSecondary()
		m.OnReleaseRequest(11)
		run1(m, 12, 20, Obs{VRRP: "FAULT", Peer: peer("BACKUP", false)})
		if !m.Hold {
			t.Fatal(c.name, "cleared early")
		}
		run1(m, 21, 21, c.last)
		if m.Hold || !strings.Contains(m.Reason, c.want) {
			t.Errorf("%s: hold %v reason %q", c.name, m.Hold, m.Reason)
		}
	}
}

func TestYield_ThePeerDiesAfterTakingTheWAN(t *testing.T) { // rig run 106
	m := activeSecondary()
	m.OnReleaseRequest(11)
	run1(m, 12, 12, Obs{VRRP: "FAULT", Peer: peer("BACKUP", false)})
	if !m.Hold {
		t.Fatal("cleared early")
	}
	run1(m, 13, 13, Obs{VRRP: "FAULT"}) // silent on the HA link and on the LAN
	at(t, m, "ready", false)
	if !strings.Contains(m.Reason, "silent on both paths") {
		t.Fatal(m.Reason)
	}
}

func TestYield_APeerAliveOnTheLANOnlyDoesNotClearEarly(t *testing.T) {
	m := activeSecondary()
	m.OnReleaseRequest(11)
	run1(m, 12, 15, Obs{VRRP: "FAULT", LANPing: true})
	if !m.Hold {
		t.Fatal("cleared")
	}
}

func TestYield_AStandbyRefuses(t *testing.T) {
	m := mk("secondary")
	run1(m, 0, 3, Obs{})
	run1(m, 4, 10, Obs{VRRP: "BACKUP", Peer: peerActive()})
	if ok, _ := m.OnReleaseRequest(11); ok || m.Hold {
		t.Fatal("a standby released")
	}
}

func TestResume_RSW14(t *testing.T) {
	m := NewMachine(0, settings("primary"), gmt, true)
	at(t, m, "ready", false)
	m.Step(0, Obs{VRRP: "MASTER"})
	at(t, m, "ready", false)
	if !m.Ready() || !strings.Contains(m.Events[0], "resumed") {
		t.Fatal(m.Events)
	}
	if !NewMachine(0, settings("primary"), gmt, false).Hold {
		t.Fatal("a normal start is held")
	}
	m = NewMachine(0, settings("secondary"), gmt, true) // a resumed guard still guards a lost WAN
	m.Step(0, Obs{VRRP: "MASTER", Peer: peerStandby()})
	m.Step(1, Obs{VRRP: "MASTER"})
	if m.Hold {
		t.Fatal("held")
	}
}

func takenBack(t *testing.T) (*Machine, float64) {
	m := startTakeback(t, delay60)
	rs := m.ReadySince
	standbyPrimary(m, 9, rs+60, 1)
	won(m, rs+61, "MASTER")
	return m, rs + 61
}

func TestStop_RSW21_IsNotAFailedTakeback(t *testing.T) {
	m, tt := takenBack(t)
	m.Step(tt+5, Obs{Peer: peerActive(), VRRP: "STOP"}) // shutdown: notify_stop writes STOP
	m.Step(tt+6, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.TBFailed != 0 || m.EffectiveDelay() != 60 {
		t.Fatal(m.TBFailed)
	}
	m, tt = takenBack(t)
	m.Stopping = true
	m.Step(tt+5, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.TBFailed != 0 {
		t.Fatal("a stopping guard counted")
	}
	for _, v := range []string{"FAULT", "BACKUP"} { // a fault or a peer takeover while running still counts
		m, tt = takenBack(t)
		m.Step(tt+5, Obs{Peer: peerActive(), VRRP: v})
		if m.TBFailed != 1 {
			t.Fatal(v, m.TBFailed)
		}
	}
}

func TestEvents_DecisionsAreLoggedOnce(t *testing.T) {
	m := mk("primary")
	run1(m, 0, 10, Obs{Peer: peerStandby()})
	if len(m.Events) != 1 || !strings.Contains(m.Events[0], "ready") {
		t.Fatal(m.Events)
	}
}

func TestReconfigure_RSW22(t *testing.T) {
	m := mk("primary")
	ch := m.Reconfigure(settings("primary", func(s *Settings) { s.Mode, s.Window, s.Delay, s.Max, s.Witness = "window", "03:00-04:00", 90, 5, true }))
	want := []string{"witness False -> True", "mode delay -> window", "delay 300 -> 90", "window None -> 03:00-04:00", "max 3 -> 5"}
	if strings.Join(ch, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", ch)
	}
}
