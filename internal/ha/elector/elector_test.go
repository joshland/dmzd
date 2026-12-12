// SPDX-License-Identifier: GPL-2.0-only

package elector

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func seeds(def int) int {
	if v, err := strconv.Atoi(os.Getenv("ELECTOR_SEEDS")); err == nil && v > 0 {
		return v
	}
	return def
}

// fault injects one random fault.
func (w *world) fault(r *rand.Rand) {
	pick := func() *node { return w.nodes[r.Intn(len(w.nodes))] }
	a, b := pick(), pick()
	for b == a {
		b = pick()
	}
	path := w.paths[r.Intn(len(w.paths))]
	switch r.Intn(14) {
	case 0:
		w.setPath(a.id, b.id, path, func(l *link) { l.loss = 0.1 + r.Float64()*0.8 })
	case 1: // one-way loss of a path
		w.setPath(a.id, b.id, path, func(l *link) { l.down = true })
	case 2: // every path between two nodes, both ways
		for _, p := range w.paths {
			w.setPath(a.id, b.id, p, func(l *link) { l.down = true })
			w.setPath(b.id, a.id, p, func(l *link) { l.down = true })
		}
	case 3: // jitter that reorders
		w.setPath(a.id, b.id, path, func(l *link) { l.dmax = time.Duration(100+r.Intn(2500)) * time.Millisecond })
	case 4:
		w.setPath(a.id, b.id, path, func(l *link) { l.dup = 0.6 })
	case 5:
		if a.up {
			w.crash(a)
		}
	case 6:
		if a.up && !a.paused {
			a.paused, a.pauseUntil = true, w.now+time.Duration(1+r.Intn(15))*time.Second
		}
	case 7:
		if a.up && !a.paused {
			w.apply(a, a.m.Shutdown(w.local(a)))
			a.up = false
			a.restartAt = w.now + time.Duration(r.Intn(6000))*time.Millisecond
		}
	case 8:
		if a.up && !a.paused {
			switch r.Intn(4) {
			case 0:
				a.in.Maintenance = !a.in.Maintenance
			case 1:
				a.in.WANDown = !a.in.WANDown
			case 2:
				a.in.CarrierDown = !a.in.CarrierDown
			case 3:
				a.in.LimiterHeld = !a.in.LimiterHeld
			}
			w.apply(a, a.m.SetInputs(w.local(a), a.in))
		}
	case 9: // an old advert, delivered late
		if len(w.history) > 0 {
			p := w.history[r.Intn(len(w.history))]
			p.at = w.now + time.Duration(r.Intn(20000))*time.Millisecond
			w.q = append(w.q, p)
		}
	case 10: // a frame from a node that is not in the group, with an absurd epoch
		if n := w.byID[a.id]; n.up && !n.paused {
			w.apply(n, n.m.Recv(w.local(n), path, Advert{From: "intruder", State: Master, Priority: 9999, Epoch: 1 << 60, Boot: 1, Seq: 1}))
		}
	case 11: // a peer advert whose epoch is absurd (a bug or a corrupt frame that passed the MAC)
		if n := w.byID[a.id]; n.up && !n.paused {
			w.apply(n, n.m.Recv(w.local(n), path, Advert{From: b.id, State: Master, Priority: 1, Epoch: 1 << 50, Boot: 7, Seq: 1}))
		}
	case 12:
		w.setPath(a.id, b.id, path, func(l *link) { *l = link{dmin: time.Millisecond, dmax: 15 * time.Millisecond} })
	case 13: // CPU starvation (2026-12-10): the node runs once every 0.2 to 4 s for 1 to 20 s, by exec (an action a run) or in-process (a batch a run)
		if a.up && !a.paused && w.now >= a.starveUntil {
			a.starvePeriod = time.Duration(200+r.Intn(3800)) * time.Millisecond
			a.starveUntil, a.nextRun, a.starveBatch = w.now+time.Duration(1+r.Intn(20))*time.Second, w.now+a.starvePeriod, r.Intn(2) == 0
		}
	}
}

type result struct {
	viol    []string
	dual    time.Duration
	none    time.Duration
	maxDual time.Duration
	maxNone time.Duration
	seed    int64
}

// randomRun is one seeded torture run: 150 s of random faults, then a calm of 90 s, then the end-state checks.
func randomRun(seed int64, mut mutation) result {
	r := rand.New(rand.NewSource(seed))
	n := []int{2, 2, 2, 3, 4}[r.Intn(5)]
	paths := 1 + r.Intn(3)
	prio := make([]int, n)
	for i := range prio {
		prio[i] = []int{100, 100, 150, 120, 100}[r.Intn(5)] // equal priorities on purpose
	}
	preempt := r.Intn(2) == 0
	w := newWorld(seed, n, paths, mut, prio, preempt, time.Duration(r.Intn(3))*time.Second)
	if r.Intn(2) == 0 {
		w.crashP = 0.05
	}
	w.dropPaused = r.Intn(2) == 0
	w.epochLoss = r.Intn(6) == 0
	w.slowDisk = r.Intn(4) == 0
	w.startAll()
	w.run(30 * time.Second)
	for t := time.Duration(0); t < 150*time.Second; t += step {
		if r.Intn(150) == 0 {
			w.fault(r)
		}
		w.tick()
	}
	w.heal()
	w.crashP = 0
	w.run(90 * time.Second)
	res := result{viol: w.viol, seed: seed}
	res.viol = append(res.viol, w.converged(preempt)...)
	res.dual, res.none, res.maxDual, res.maxNone = w.dual, w.none, w.maxDual, w.maxNone
	if len(res.viol) > 0 {
		res.viol = append(res.viol, fmt.Sprintf("(seed %d: n=%d paths=%d prio=%v preempt=%v epochLoss=%v slowDisk=%v)", seed, n, paths, prio, preempt, w.epochLoss, w.slowDisk))
	}
	return res
}

// R-ELECT-22. TestTorture_RELECT22_RandomFaults: 150 s of random faults (loss, one-way loss, partitions, jitter, duplication, crashes at any point of a
// transition, pauses, clean stops, input flaps, replayed and absurd adverts) on 2 to 4 nodes and 1 to 3 paths, then a calm: the invariants hold throughout and the
// group converges to one MASTER (the best ranked one with preemption). ELECTOR_SEEDS=5000 for a long run; a failing seed replays exactly.
func TestTorture_RELECT22_RandomFaults(t *testing.T) {
	var worstDual, worstNone time.Duration
	failed := 0
	for s := int64(1); s <= int64(seeds(60)); s++ {
		res := randomRun(s, mutNone)
		if res.maxDual > worstDual {
			worstDual = res.maxDual
		}
		if res.maxNone > worstNone {
			worstNone = res.maxNone
		}
		if len(res.viol) > 0 {
			failed++
			if failed <= 5 {
				t.Errorf("seed %d:\n  %s", s, strings.Join(res.viol, "\n  "))
			}
		}
	}
	t.Logf("longest stretch with two VIP holders: %v; with none: %v (faults included: a full partition is split brain by design without a witness)", worstDual, worstNone)
}

// directed builds a calm world and lets it settle.
func directed(prio []int, preempt bool, pdelay time.Duration, mut mutation) *world {
	w := newWorld(1, len(prio), 2, mut, prio, preempt, pdelay)
	for _, n := range w.nodes {
		n.rate = 1
	}
	return w
}

// R-ELECT-5, R-ELECT-6. TestElect_RELECT5_SimultaneousStartNeverHasTwoHolders: both nodes come up together: no instant with two holders, the higher
// priority wins, and nobody takes MASTER before the startup grace.
func TestElect_RELECT5_SimultaneousStartNeverHasTwoHolders(t *testing.T) {
	for _, preempt := range []bool{false, true} {
		w := directed([]int{100, 150}, preempt, 0, mutNone)
		w.warm = 0
		w.startAll()
		w.run(8 * time.Second)
		if w.holders != 0 {
			t.Errorf("preempt=%v: a node took MASTER inside the startup grace", preempt)
		}
		w.run(40 * time.Second)
		if h := w.holder(); h == nil || h.id != "n1" {
			t.Errorf("preempt=%v: the higher priority n1 should hold the VIPs", preempt)
		}
		if w.dual != 0 {
			t.Errorf("preempt=%v: two holders for %v at a simultaneous start", preempt, w.dual)
		}
		if len(w.viol) > 0 {
			t.Errorf("%v", w.viol)
		}
	}
}

// R-ELECT-5, R-ELECT-8. TestElect_RELECT8_PreemptionAndItsAbsence: a higher-ranked node that starts late takes MASTER with preemption and
// leaves it alone without; the takeover shows no more than a few network delays of two holders.
func TestElect_RELECT8_PreemptionAndItsAbsence(t *testing.T) {
	for _, preempt := range []bool{false, true} {
		w := directed([]int{150, 100}, preempt, 2*time.Second, mutNone)
		w.warm = 0
		w.byID["n0"].up = false
		w.byID["n0"].restartAt = 30 * time.Second
		w.startNode(w.byID["n1"], true)
		w.run(25 * time.Second)
		if h := w.holder(); h == nil || h.id != "n1" {
			t.Fatalf("preempt=%v: n1 alone should hold the VIPs", preempt)
		}
		w.run(60 * time.Second)
		h := w.holder()
		if h == nil {
			t.Fatalf("preempt=%v: no holder", preempt)
		}
		if want := map[bool]string{false: "n1", true: "n0"}[preempt]; h.id != want {
			t.Errorf("preempt=%v: %s holds the VIPs, want %s", preempt, h.id, want)
		}
		if w.maxDual > 100*time.Millisecond {
			t.Errorf("preempt=%v: two holders for %v", preempt, w.maxDual)
		}
		if len(w.viol) > 0 {
			t.Errorf("%v", w.viol)
		}
	}
}

// R-ELECT-11, R-ELECT-13. TestElect_RELECT13_KilledMasterLosesItsVIPsBeforeTheTakeover: kill -9 of the master: its VIPs expire on their own before the
// backup takes over (no instant with two holders), and the blackout is about one dead interval. A clean stop hands over at once.
func TestElect_RELECT13_KilledMasterLosesItsVIPsBeforeTheTakeover(t *testing.T) {
	for _, clean := range []bool{false, true} {
		w := directed([]int{150, 100}, false, 0, mutNone)
		w.startAll()
		w.run(30 * time.Second)
		w.warm = w.now
		m := w.byID["n0"]
		if w.holder() != m {
			t.Fatal("n0 should be master")
		}
		if clean {
			w.apply(m, m.m.Shutdown(w.local(m)))
			m.up, m.restartAt = false, w.now+time.Hour
		} else {
			w.crash(m)
			m.restartAt = w.now + time.Hour
		}
		w.run(15 * time.Second)
		if h := w.holder(); h == nil || h.id != "n1" {
			t.Fatalf("clean=%v: n1 should take over", clean)
		}
		if w.dual != 0 {
			t.Errorf("clean=%v: two holders for %v", clean, w.dual)
		}
		limit := 4 * time.Second
		if clean {
			limit = 200 * time.Millisecond
		}
		if w.none > limit {
			t.Errorf("clean=%v: blackout %v, want at most %v", clean, w.none, limit)
		}
		t.Logf("clean=%v: blackout %v", clean, w.none)
	}
}

// R-ELECT-13. TestElect_RELECT13_PausedMasterDoesNotComeBackBelievingItIsMaster: a master frozen for 12 s (a paused VM, a hung process): the peer
// takes over; on resume the old master gives up before it refreshes anything, even when it received nothing while frozen.
func TestElect_RELECT13_PausedMasterDoesNotComeBackBelievingItIsMaster(t *testing.T) {
	for _, drop := range []bool{false, true} {
		w := directed([]int{150, 100}, false, 0, mutNone)
		w.dropPaused = drop
		w.startAll()
		w.run(30 * time.Second)
		w.warm = w.now
		m := w.byID["n0"]
		m.paused, m.pauseUntil = true, w.now+12*time.Second
		w.run(40 * time.Second)
		if h := w.holder(); h == nil || h.id != "n1" {
			t.Fatalf("drop=%v: n1 should hold the VIPs", drop)
		}
		if w.dual != 0 {
			t.Errorf("drop=%v: two holders for %v after the resume", drop, w.dual)
		}
		if len(w.viol) > 0 {
			t.Errorf("%v", w.viol)
		}
	}
}

// R-ELECT-7, R-ELECT-9. TestElect_RELECT9_OneWayLoss: adverts of one node do not reach the other (either direction, on every path): the group ends
// with exactly one MASTER, whichever way the loss goes, with and without preemption, and does not flap.
func TestElect_RELECT9_OneWayLoss(t *testing.T) {
	for _, preempt := range []bool{false, true} {
		for _, dir := range [][2]string{{"n0", "n1"}, {"n1", "n0"}} {
			w := directed([]int{150, 100}, preempt, time.Second, mutNone)
			w.startAll()
			w.run(30 * time.Second)
			for _, p := range w.paths {
				w.setPath(dir[0], dir[1], p, func(l *link) { l.down = true })
			}
			w.run(60 * time.Second)
			w.warm = w.now
			w.run(120 * time.Second)
			if w.holder() == nil {
				t.Errorf("preempt=%v %v: holders=%d at the end", preempt, dir, w.holders)
			}
			if w.dual != 0 || w.transits > 40 {
				t.Errorf("preempt=%v %v: dual %v, %d takeovers (flapping)", preempt, dir, w.dual, w.transits)
			}
			if len(w.viol) > 0 {
				t.Errorf("%v", w.viol)
			}
		}
	}
}

// R-ELECT-8. TestElect_RELECT8_MaintenanceMovesTheVIPs: maintenance on the master hands the VIPs to a better-ranked healthy backup with no
// preemption; with no better-ranked backup the master keeps them.
func TestElect_RELECT8_MaintenanceMovesTheVIPs(t *testing.T) {
	w := directed([]int{150, 100}, false, 0, mutNone)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	m.in.Maintenance = true
	w.apply(m, m.m.SetInputs(w.local(m), m.in))
	w.run(10 * time.Second)
	if h := w.holder(); h == nil || h.id != "n1" {
		t.Fatalf("maintenance on n0 should move the VIPs to n1")
	}
	n1 := w.byID["n1"]
	n1.in.Maintenance = true // n1 20, n0 70: n0 outranks, preempt is off: n1 keeps them
	w.apply(n1, n1.m.SetInputs(w.local(n1), n1.in))
	w.run(20 * time.Second)
	if h := w.holder(); h == nil {
		t.Fatalf("a holder must remain")
	}
	if w.dual != 0 {
		t.Errorf("two holders for %v", w.dual)
	}
}

// R-ELECT-16. TestElect_RELECT16_FaultAndReturn: a master whose carrier goes leaves at once; when the carrier comes back it listens first and
// does not take the VIPs back from a healthy peer without preemption.
func TestElect_RELECT16_FaultAndReturn(t *testing.T) {
	w := directed([]int{150, 100}, false, 0, mutNone)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	m.in.CarrierDown = true
	w.apply(m, m.m.SetInputs(w.local(m), m.in))
	w.run(10 * time.Second)
	if h := w.holder(); h == nil || h.id != "n1" {
		t.Fatal("n1 should hold the VIPs while n0 is in FAULT")
	}
	m.in.CarrierDown = false
	w.apply(m, m.m.SetInputs(w.local(m), m.in))
	w.run(30 * time.Second)
	if h := w.holder(); h == nil || h.id != "n1" {
		t.Error("n0 came back and, without preemption, took the VIPs from n1")
	}
	if w.dual != 0 || len(w.viol) > 0 {
		t.Errorf("dual %v %v", w.dual, w.viol)
	}
}

// R-ELECT-26. TestElect_RELECT26_GroupOfFour: four nodes with distinct priorities start together: the best ranked is MASTER; kill it, the next takes
// over, and so on down to the last; one holder at all times after the start and never two.
func TestElect_RELECT26_GroupOfFour(t *testing.T) {
	w := directed([]int{100, 140, 120, 160}, false, 0, mutNone)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	for _, want := range []string{"n3", "n1", "n2", "n0"} {
		h := w.holder()
		if h == nil || h.id != want {
			t.Fatalf("holder %v, want %s", h, want)
		}
		w.crash(h)
		h.restartAt = w.now + time.Hour
		w.run(15 * time.Second)
	}
	if w.dual != 0 {
		t.Errorf("two holders for %v", w.dual)
	}
}

// R-ELECT-5. TestElect_RELECT5_HostileAdverts: a frame from outside the group, a replayed advert, a stale sequence number and an absurd epoch
// change nothing.
func TestElect_RELECT5_HostileAdverts(t *testing.T) {
	m := New(Config{ID: "a", Peers: []string{"b"}, Priority: 100}, 1)
	m.Start(0, Inputs{})
	if a := m.Recv(time.Second, "p", Advert{From: "x", State: Master, Priority: 999, Epoch: 5, Boot: 1, Seq: 1}); len(a) != 0 {
		t.Errorf("an advert from outside the group acted: %v", a)
	}
	m.Recv(time.Second, "p", Advert{From: "b", State: Backup, Priority: 90, Epoch: 0, Boot: 1, Seq: 10})
	m.Recv(2*time.Second, "p", Advert{From: "b", State: Master, Priority: 999, Epoch: 99, Boot: 1, Seq: 9}) // older Seq: replay
	if m.Epoch() != 0 {
		t.Errorf("a replayed advert moved the epoch to %d", m.Epoch())
	}
	m.Recv(2*time.Second, "p", Advert{From: "b", State: Master, Priority: 1, Epoch: 1 << 50, Boot: 1, Seq: 11})
	if m.Epoch() != 0 {
		t.Errorf("an absurd epoch was believed: %d", m.Epoch())
	}
}

// R-ELECT-5. TestElect_RELECT5_ReplayOfADeadMastersAdvertProvesNothing: the master is killed and its last advert is replayed every 500 ms for 20 s
// (inside any frame-level replay window): the backup still takes over within the dead interval of the last real advert.
func TestElect_RELECT5_ReplayOfADeadMastersAdvertProvesNothing(t *testing.T) {
	if dReplay(mutNone) {
		t.Error("a replayed advert kept a dead master alive")
	}
}

// R-ELECT-9. TestElect_RELECT9_TheNodeThatTookOverKeepsTheVIPs: a full partition splits the pair, the backup takes over (epoch above the master's),
// the partition heals: the stale master yields, whatever its priority, and the VIPs move once, not back and forth.
func TestElect_RELECT9_TheNodeThatTookOverKeepsTheVIPs(t *testing.T) {
	if dPartitionHeal(mutNone) {
		t.Error("after the heal the VIPs went back to the stale higher-priority master")
	}
}

// R-ELECT-22. TestMutations_RELECT22_TheSuiteCatchesBrokenVariants: each deliberately broken variant of the machine must fail the directed tests or
// the random runs; a variant that passes means the torture does not look where that bug lives.
func TestMutations_RELECT22_TheSuiteCatchesBrokenVariants(t *testing.T) {
	names := map[mutation]string{mutNoFloor: "no clock floor on the epoch", mutNeverDead: "peer never dead", mutNoYield: "no yield", mutNoStall: "no stall check",
		mutNoGrace: "no startup grace", mutIgnoreEpoch: "contention ignores the epoch", mutNoSeq: "no sequence check", mutNoStopAdvert: "no stop advert",
		mutRefreshFromNow: "refresh counts from now"}
	for mut, name := range names {
		caught := false
		// directed: the same scenarios with the broken machine
		for _, f := range []func(mutation) bool{dSimultaneous, dKilled, dPaused, dOneWay, dClean, dPreempt, dReplay, dPartitionHeal, dStarved} {
			if f(mut) {
				caught = true
				break
			}
		}
		for s := int64(1); !caught && s <= 40; s++ {
			if r := randomRun(s, mut); len(r.viol) > 0 {
				caught = true
			}
		}
		if !caught {
			t.Errorf("mutation %q passes every directed and random check", name)
		}
	}
}

// the directed scenarios as predicates that report a failure, for the mutation test.
func dStarved(mut mutation) bool {
	w := directed([]int{150, 100}, false, 0, mut)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	m.starveUntil, m.starvePeriod, m.nextRun = w.now+20*time.Second, time.Second, w.now+time.Second
	w.run(40 * time.Second)
	return w.maxDual != 0 || w.holder() == nil || len(w.viol) > 0
}

func dSimultaneous(mut mutation) bool {
	w := directed([]int{100, 150}, false, 0, mut)
	w.warm = 0
	w.startAll()
	w.run(40 * time.Second)
	return w.dual != 0 || len(w.viol) > 0
}

func dKilled(mut mutation) bool {
	w := directed([]int{150, 100}, false, 0, mut)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	w.crash(m)
	m.restartAt = w.now + time.Hour
	w.run(15 * time.Second)
	h := w.holder()
	return w.dual != 0 || h == nil || h.id != "n1" || len(w.viol) > 0 || w.none > 4*time.Second
}

func dClean(mut mutation) bool {
	w := directed([]int{150, 100}, false, 0, mut)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	w.apply(m, m.m.Shutdown(w.local(m)))
	m.up, m.restartAt = false, w.now+time.Hour
	w.run(15 * time.Second)
	return w.none > 200*time.Millisecond
}

func dPaused(mut mutation) bool {
	w := directed([]int{150, 100}, false, 0, mut)
	w.dropPaused = true
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	m.paused, m.pauseUntil = true, w.now+12*time.Second
	w.run(40 * time.Second)
	return w.dual != 0 || len(w.viol) > 0
}

func dOneWay(mut mutation) bool {
	w := directed([]int{150, 100}, true, time.Second, mut)
	w.startAll()
	w.run(30 * time.Second)
	for _, p := range w.paths {
		w.setPath("n1", "n0", p, func(l *link) { l.down = true })
	}
	w.run(60 * time.Second)
	w.warm = w.now
	w.run(60 * time.Second)
	return w.dual != 0 || w.holder() == nil
}

func dPreempt(mut mutation) bool {
	w := directed([]int{150, 100}, true, 0, mut)
	w.warm = 0
	w.byID["n0"].up = false
	w.byID["n0"].restartAt = 30 * time.Second
	w.startNode(w.byID["n1"], true)
	w.run(120 * time.Second)
	h := w.holder()
	return h == nil || h.id != "n0" || w.maxDual > 100*time.Millisecond || len(w.viol) > 0
}

func dReplay(mut mutation) bool {
	w := directed([]int{150, 100}, false, 0, mut)
	w.startAll()
	w.run(30 * time.Second)
	w.warm = w.now
	m := w.byID["n0"]
	w.crash(m)
	m.restartAt = w.now + time.Hour
	var last Advert
	for _, p := range w.history {
		if p.adv.From == "n0" && p.adv.Seq > last.Seq {
			last = p.adv
		}
	}
	for t := time.Duration(0); t < 20*time.Second; t += step {
		if t%(500*time.Millisecond) == 0 {
			w.q = append(w.q, pending{at: w.now + step, to: "n1", path: "p0", adv: last})
		}
		w.tick()
	}
	h := w.holder()
	return h == nil || h.id != "n1" || w.none > 4*time.Second
}

func dPartitionHeal(mut mutation) bool {
	w := directed([]int{150, 100}, false, 0, mut)
	w.startAll()
	w.run(30 * time.Second)
	for _, p := range w.paths {
		w.setPath("n0", "n1", p, func(l *link) { l.down = true })
		w.setPath("n1", "n0", p, func(l *link) { l.down = true })
	}
	w.run(20 * time.Second) // both hold the VIPs: split brain by design without a witness
	w.setAll(func(l *link) { *l = link{dmin: time.Millisecond, dmax: 15 * time.Millisecond} })
	w.run(30 * time.Second)
	h := w.holder()
	return h == nil || h.id != "n1" || len(w.viol) > 0
}

// R-ELECT-27. TestElect_RELECT27_TakeoverBurst: a node that takes MASTER sends four more adverts at a tenth of the advert interval, then returns to the normal
// rate; a node that does not take MASTER sends none.
func TestElect_RELECT27_TakeoverBurst(t *testing.T) {
	cfg := Config{ID: "n2", Peers: []string{"n1"}, Priority: 100, StartupGrace: time.Millisecond}
	m := New(cfg, 2)
	m.Start(0, Inputs{})
	step := 100 * time.Millisecond
	now := time.Duration(0)
	sends := func(a []Action) int {
		n := 0
		for _, x := range a {
			if x.Kind == ActSend {
				n++
			}
		}
		return n
	}
	// the peer is master and heard for a while
	for ; now < 3*time.Second; now += step {
		if now%time.Second == 0 {
			m.Recv(now, "ha0", Advert{From: "n1", State: Master, Priority: 150, Epoch: 1, Boot: 1, Seq: uint64(now/time.Second) + 1, Hears: []string{"n2"}})
		}
		m.Tick(now)
	}
	if m.State() != Backup {
		t.Fatalf("state %v, want BACKUP", m.State())
	}
	// the peer goes silent: count the adverts of every 100 ms step from the takeover until two seconds later
	var tookAt time.Duration
	var per []int
	for ; now < 10*time.Second; now += step {
		before := m.State()
		a := m.Tick(now)
		if before != Master && m.State() == Master {
			tookAt = now
		}
		if tookAt != 0 {
			per = append(per, sends(a))
		}
		if tookAt != 0 && now-tookAt >= 2*time.Second {
			break
		}
	}
	if tookAt == 0 {
		t.Fatal("never took MASTER")
	}
	total := 0
	for _, n := range per[:5] {
		total += n
	}
	if total != 5 {
		t.Errorf("sends in the first 500 ms after the takeover = %d (%v), want %d", total, per, 5)
	}
	rest := 0
	for _, n := range per[6:] {
		rest += n
	}
	if rest > 2 {
		t.Errorf("after the burst the rate must be normal, got %d sends in the next 1.4 s (%v)", rest, per)
	}
}

// R-ELECT-13 (lab scenario cpu-cap, 2026-12-10): a master starved of CPU runs once every period, so a refresh of its VIPs can land long after
// its last advert. The peer takes over one dead interval after that advert; the VIPs must be gone by then: their lifetime counts from the last
// advert sent, not from when the host got round to the refresh (the old core held two holders for 5 to 8 s here), and a MASTER whose lease has
// lapsed steps down instead of taking the VIPs back with its next advert (that advert can arrive after the peer took over: 149 of 1800 seeded
// runs gave two holders, up to 2 s, 2026-12-11; one seed had hidden it) and then ranks lowest for a while, so the healthy peer takes the role
// and keeps it (without that the starved node took it back each time it ran: 8.5 s without a holder in 20 s at a 2.5 s period). Two hosts:
// one that makes its calls in-process (the guard: a batch a period), which keeps the VIPs without a break while the period is at most the VIP
// lifetime less one advert interval and otherwise has no gap longer than a takeover; and one that execs a tool per action (labd -addr ip:
// each action a whole period). Neither may give two holders. Whichever node holds the VIPs when the starvation ends keeps them, alone.
func TestElect_RELECT13_StarvedMasterLosesItsVIPsBeforeTheTakeover(t *testing.T) {
	seeds := int64(30)
	if testing.Short() {
		seeds = 5
	}
	for _, batch := range []bool{true, false} {
		for _, period := range []time.Duration{300 * time.Millisecond, 700 * time.Millisecond, time.Second, 1500 * time.Millisecond, 2 * time.Second, 2500 * time.Millisecond, 4 * time.Second} {
			duals, lapses := 0, 0
			var none, worst time.Duration
			for seed := int64(1); seed <= seeds; seed++ {
				w := newWorld(seed, 2, 2, mutNone, []int{150, 100}, false, 0)
				for _, n := range w.nodes {
					n.rate = 1
				}
				w.startAll()
				w.run(30 * time.Second)
				w.warm = w.now
				m := w.byID["n0"]
				if w.holder() != m {
					t.Fatalf("seed %d: n0 should be master", seed)
				}
				m.starveUntil, m.starvePeriod, m.nextRun, m.starveBatch = w.now+20*time.Second, period, w.now+period, batch
				w.run(40 * time.Second)
				none += w.none
				if w.maxDual != 0 {
					duals++
					worst = max(worst, w.maxDual)
				}
				if w.none != 0 {
					lapses++
				}
				if w.holder() == nil {
					t.Errorf("in-process %v, period %v, seed %d: no single holder after the starvation", batch, period, seed)
				}
				if w.maxDual != 0 {
					t.Errorf("in-process %v, period %v, seed %d: two holders for %v (longest %v)", batch, period, seed, w.dual, w.maxDual)
				}
				if batch && w.maxNone > m.m.Dead() {
					t.Errorf("in-process, period %v, seed %d: no holder for %v at a stretch, longer than a takeover", period, seed, w.maxNone)
				}
				if batch && period <= m.m.VIPLifetime()-time.Second && w.none != 0 {
					t.Errorf("in-process, period %v, seed %d: the VIPs lapsed for %v although the host ran within their lifetime", period, seed, w.none)
				}
			}
			t.Logf("in-process %v, period %v: %d of %d seeds with two holders (longest %v), %d with a gap, mean no-holder %v", batch, period, duals, seeds,
				worst, lapses, none/time.Duration(seeds))
		}
	}
}

// R-ELECT-21, Q-HA-54 B. TestElect_RELECT21_AnotherKeyOnTheHALinkHoldsBackTheTakeover: adverts of the pinned peer that fail their MAC on the HA link
// (the nodes hold different keys) keep a BACKUP from taking over while the peer says MASTER, or BACKUP and outranks it; they never depose a
// MASTER, and when they stop the BACKUP takes over as for a dead peer.
func TestElect_RELECT21_AnotherKeyOnTheHALinkHoldsBackTheTakeover(t *testing.T) {
	run := func(prio int, peer Advert, from, until time.Duration, startMaster bool) *Machine {
		m := New(Config{ID: "b", Peers: []string{"a"}, Priority: prio}, 1)
		m.Start(0, Inputs{})
		now := time.Duration(0)
		if startMaster {
			for ; m.State() != Master && now < 30*time.Second; now += 100 * time.Millisecond {
				m.Tick(now)
			}
		}
		for ; now < until; now += 100 * time.Millisecond {
			if now >= from && now%time.Second == 0 {
				m.HeardUnverified(now, peer)
			}
			m.Tick(now)
		}
		return m
	}
	for _, c := range []struct {
		name        string
		prio        int
		peer        Advert
		startMaster bool
		want        State
	}{
		{"the peer says MASTER: the backup stays", 100, Advert{From: "a", State: Master, Priority: 150}, false, Backup},
		{"the peer is a higher BACKUP: this one waits", 100, Advert{From: "a", State: Backup, Priority: 150}, false, Backup},
		{"the peer is a lower BACKUP: this one takes over", 150, Advert{From: "a", State: Backup, Priority: 100}, false, Master},
		{"a MASTER is never deposed", 100, Advert{From: "a", State: Master, Priority: 200}, true, Master},
		{"not the peer: ignored", 100, Advert{From: "x", State: Master, Priority: 150}, false, Master},
	} {
		t.Run(c.name, func(t *testing.T) {
			if m := run(c.prio, c.peer, 0, 30*time.Second, c.startMaster); m.State() != c.want {
				t.Errorf("state %v, want %v", m.State(), c.want)
			}
		})
	}
	// the mismatched peer goes silent: the backup takes over within a dead interval and the startup grace
	m := New(Config{ID: "b", Peers: []string{"a"}, Priority: 100}, 1)
	m.Start(0, Inputs{})
	for now := time.Duration(0); now < 40*time.Second; now += 100 * time.Millisecond {
		if now < 20*time.Second && now%time.Second == 0 {
			m.HeardUnverified(now, Advert{From: "a", State: Master, Priority: 150})
		}
		m.Tick(now)
		if now < 20*time.Second && m.State() == Master {
			t.Fatalf("took over at %v while the peer was heard", now)
		}
	}
	if m.State() != Master {
		t.Errorf("state %v after the mismatched peer went silent, want MASTER", m.State())
	}
}
