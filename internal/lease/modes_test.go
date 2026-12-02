// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"strings"
	"testing"
	"time"
)

func startupWitness(st State) *Witness {
	w := NewWitness(DefaultL, DefaultG, st, 0)
	w.SetStartup(Startup{S: 30 * time.Second, X: 2})
	return w
}

func TestWitnessMode_RSW29_StartupGrantsNothingNewUntilEstablished(t *testing.T) {
	cases := []struct {
		name  string
		steps func(w *Witness) (mode string, a Answer)
		mode  string
		kind  string
		why   string
	}{
		{"acquire in startup is refused with the time left", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			w.Confirm("a")
			a := w.Handle(10*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeStartup, KindRefuse, "starting, 20 s left"},
		{"30 s but one confirmation: still startup", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			a := w.Handle(31*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeStartup, KindRefuse, "starting"},
		{"30 s and two confirmations from the one node heard: established, the grant works", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			w.Confirm("a")
			a := w.Handle(31*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeEstablished, KindGrant, ""},
		{"two nodes heard: both need two", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			w.Confirm("a")
			w.Confirm("b")
			a := w.Handle(31*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeStartup, KindRefuse, "starting"},
		{"two nodes, two each", func(w *Witness) (string, Answer) {
			for _, n := range []string{"a", "a", "b", "b"} {
				w.Confirm(n)
			}
			a := w.Handle(31*time.Second, OpAcquire, "b", 0)
			return a.Mode, a
		}, ModeEstablished, KindGrant, ""},
		{"nobody heard: it stays in startup however long", func(w *Witness) (string, Answer) {
			a := w.Handle(3600*time.Second, OpProbe, "a", 0)
			return a.Mode, a
		}, ModeStartup, KindInfo, ""},
		{"a clock that is not accepted holds startup", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			w.Confirm("a")
			w.ClockRejected(25 * time.Second)
			a := w.Handle(31*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeStartup, KindRefuse, "starting"},
		{"the clock accepted again after the window", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			w.Confirm("a")
			w.ClockRejected(25 * time.Second)
			a := w.Handle(36*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeEstablished, KindGrant, ""},
		{"nodes heard but never confirmed twice for 2 x S: faulted, startup-stuck", func(w *Witness) (string, Answer) {
			w.Confirm("a")
			a := w.Handle(61*time.Second, OpAcquire, "a", 0)
			return a.Mode, a
		}, ModeFaulted, KindRefuse, "faulted: startup-stuck"},
	}
	for _, c := range cases {
		w := startupWitness(State{})
		mode, a := c.steps(w)
		if mode != c.mode || a.Kind != c.kind || !strings.Contains(a.Reason, c.why) {
			t.Errorf("%s: mode %s %s (%s), want %s %s ~ %q", c.name, mode, a.Kind, a.Reason, c.mode, c.kind, c.why)
		}
	}
	// startup-stuck is not latched: the missing confirmation arrives, the witness is established
	w := startupWitness(State{})
	w.Confirm("a")
	if m, _, _ := w.Mode(61 * time.Second); m != ModeFaulted {
		t.Fatal(m)
	}
	w.Confirm("a")
	if m, _, _ := w.Mode(62 * time.Second); m != ModeEstablished {
		t.Errorf("mode %s after the confirmation, want established", m)
	}
	// established is latched: a later clock rejection does not take it back (that is the server's fault rule)
	w.ClockRejected(63 * time.Second)
	if m, _, _ := w.Mode(64 * time.Second); m != ModeEstablished {
		t.Errorf("established must stay established, got %s", m)
	}
}

func TestWitnessMode_RSW29_StartupHonoursTheRecordedHolderAndAdoptsAHigherEpoch(t *testing.T) {
	cases := []struct {
		name   string
		state  State
		node   string
		op     string
		epoch  uint64
		kind   string
		holder string
		ep     uint64
		lost   bool
	}{
		{"the recorded holder renews at once in startup", State{Holder: "a", Epoch: 4}, "a", OpRenew, 4, KindGrant, "a", 4, false},
		{"another node is not granted in startup", State{Holder: "a", Epoch: 4}, "b", OpAcquire, 0, KindRefuse, "a", 4, false},
		{"a stale epoch is refused in startup", State{Holder: "a", Epoch: 4}, "a", OpRenew, 3, KindRefuse, "a", 4, false},
		{"lost state: the holder's higher epoch is adopted", State{}, "a", OpRenew, 7, KindGrant, "a", 7, true},
		{"lost state: a recorded lower epoch gives way to a node's higher one", State{Holder: "a", Epoch: 2}, "b", OpRenew, 9, KindGrant, "b", 9, true},
		{"lost state: epoch 0 is nothing to adopt", State{}, "a", OpRenew, 0, KindRefuse, "", 0, false},
	}
	for _, c := range cases {
		w := startupWitness(c.state)
		a := w.Handle(time.Second, c.op, c.node, c.epoch)
		if a.Kind != c.kind || a.Holder != c.holder || a.Epoch != c.ep || a.StateLost != c.lost || a.Mode != ModeStartup {
			t.Errorf("%s: %s holder=%q epoch=%d lost=%v mode=%s (%s), want %s %q %d %v", c.name, a.Kind, a.Holder, a.Epoch, a.StateLost, a.Mode, a.Reason, c.kind, c.holder, c.ep, c.lost)
		}
	}
	// after adoption the witness never answers lower than the node has seen, and the adopted holder's promise protects it
	w := startupWitness(State{})
	w.Handle(time.Second, OpRenew, "a", 7)
	if a := w.Handle(2*time.Second, OpRenew, "b", 3); a.Kind != KindRefuse || a.Epoch != 7 {
		t.Errorf("a lower epoch must be refused and the answer must say 7: %+v", a)
	}
	w.Confirm("a")
	w.Confirm("a")
	if a := w.Handle(31*time.Second, OpAcquire, "b", 0); a.Kind != KindGrant || a.Epoch != 8 {
		t.Errorf("after the promise ended b is granted epoch 8, not 1: %+v", a)
	}
	if !w.StateLost() {
		t.Error("state_lost stays flagged for the run")
	}
}

func TestWitnessMode_RSW29_FaultedAndStoppingRefuseAsTheContractSays(t *testing.T) {
	// faulted: up and answering, does not grant, probes still answered with the cause
	w := NewWitness(DefaultL, DefaultG, State{Holder: "a", Epoch: 2}, 0)
	w.Fault(CauseStateWrite)
	for _, op := range []string{OpAcquire, OpRenew, OpRelease, OpSeize} {
		a := w.Handle(5*time.Second, op, "a", 2)
		if a.Kind != KindRefuse || a.Mode != ModeFaulted || a.Cause != CauseStateWrite || !strings.Contains(a.Reason, "faulted: state-write") {
			t.Errorf("faulted %s: %+v", op, a)
		}
	}
	if a := w.Handle(5*time.Second, OpProbe, "a", 0); a.Kind != KindInfo || a.Mode != ModeFaulted || a.Cause != CauseStateWrite {
		t.Errorf("faulted probe: %+v", a)
	}
	w.ClearFault()
	if a := w.Handle(6*time.Second, OpRenew, "a", 2); a.Kind != KindGrant || a.Mode != ModeEstablished {
		t.Errorf("after the fault ended: %+v", a)
	}
	// stopping: no new grants, the holder's renewal honoured, a release honoured
	w = NewWitness(DefaultL, DefaultG, State{Holder: "a", Epoch: 2}, 0)
	w.Stop()
	if a := w.Handle(5*time.Second, OpAcquire, "b", 0); a.Kind != KindRefuse || a.Reason != "stopping" || a.Mode != ModeStopping {
		t.Errorf("stopping acquire: %+v", a)
	}
	if a := w.Handle(5*time.Second, OpRenew, "a", 2); a.Kind != KindGrant {
		t.Errorf("a stopping witness must still honour the holder's renewal: %+v", a)
	}
	if a := w.Handle(5*time.Second, OpSeize, "b", 0); a.Kind != KindRefuse {
		t.Errorf("stopping seize: %+v", a)
	}
}

func TestWitnessMode_RSW29_SeizeMovesTheLeaseAtOnceWithAHigherEpoch(t *testing.T) {
	cases := []struct {
		name   string
		node   string
		epoch  uint64
		holder string
		ep     uint64
		change bool
	}{
		{"another node seizes while the holder's promise runs", "b", 0, "b", 2, true},
		{"the holder seizing again keeps its epoch", "a", 0, "a", 1, false},
	}
	for _, c := range cases {
		w := NewWitness(DefaultL, DefaultG, State{}, 0)
		w.Handle(0, OpAcquire, "a", 0)
		a := w.Handle(100*time.Millisecond, OpSeize, c.node, c.epoch)
		if a.Kind != KindGrant || a.Holder != c.holder || a.Epoch != c.ep || a.Changed != c.change {
			t.Errorf("%s: %+v", c.name, a)
		}
	}
	// the displaced holder is stale at once
	w := NewWitness(DefaultL, DefaultG, State{}, 0)
	w.Handle(0, OpAcquire, "a", 0)
	w.Handle(100*time.Millisecond, OpSeize, "b", 0)
	if a := w.Handle(200*time.Millisecond, OpRenew, "a", 1); a.Kind != KindRefuse {
		t.Errorf("the old holder must be refused: %+v", a)
	}
	// seize is refused in startup
	w = startupWitness(State{})
	if a := w.Handle(time.Second, OpSeize, "a", 0); a.Kind != KindRefuse {
		t.Errorf("startup seize: %+v", a)
	}
}
