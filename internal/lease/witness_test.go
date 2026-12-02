// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

type wstep struct {
	at    time.Duration
	op    string
	node  string
	epoch uint64
	kind  string
	hold  string
	ep    uint64
}

func TestWitness_RSW29_GrantTable(t *testing.T) {
	cases := []struct {
		name  string
		steps []wstep
	}{
		{"first acquire gets epoch 1", []wstep{{0, OpAcquire, "a", 0, KindGrant, "a", 1}}},
		{"renew keeps the epoch", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{200 * ms, OpRenew, "a", 1, KindGrant, "a", 1},
			{400 * ms, OpRenew, "a", 1, KindGrant, "a", 1}}},
		{"another node is refused while the promise runs (L+G)", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{1499 * ms, OpAcquire, "b", 0, KindRefuse, "a", 1}}},
		{"another node is granted once the promise ended, the epoch advances", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{1500 * ms, OpAcquire, "b", 0, KindGrant, "b", 2}}},
		{"a stale epoch is refused after the lease moved", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{2 * time.Second, OpAcquire, "b", 0, KindGrant, "b", 2},
			{2100 * ms, OpRenew, "a", 1, KindRefuse, "b", 2}}},
		{"a renew with a wrong epoch of the holder is refused", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{100 * ms, OpRenew, "a", 7, KindRefuse, "a", 1}}},
		{"renew with nothing held is refused: acquire first", []wstep{
			{0, OpRenew, "a", 1, KindRefuse, "", 0}}},
		{"the same holder acquiring again keeps its epoch", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{5 * time.Second, OpAcquire, "a", 0, KindGrant, "a", 1}}},
		{"release clears the promise at once", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{100 * ms, OpRelease, "a", 1, KindGrant, "a", 1},
			{110 * ms, OpAcquire, "b", 0, KindGrant, "b", 2}}},
		{"a release by a stale holder changes nothing", []wstep{
			{0, OpAcquire, "a", 0, KindGrant, "a", 1},
			{100 * ms, OpRelease, "b", 1, KindRefuse, "a", 1},
			{200 * ms, OpAcquire, "b", 0, KindRefuse, "a", 1}}},
		{"probe changes nothing", []wstep{
			{0, OpProbe, "b", 0, KindInfo, "", 0},
			{10 * ms, OpAcquire, "a", 0, KindGrant, "a", 1},
			{20 * ms, OpProbe, "b", 0, KindInfo, "a", 1},
			{30 * ms, OpAcquire, "b", 0, KindRefuse, "a", 1}}},
		{"unknown op is refused", []wstep{{0, "steal", "a", 0, KindRefuse, "", 0}}},
	}
	for _, c := range cases {
		w := NewWitness(DefaultL, DefaultG, State{}, 0)
		for i, s := range c.steps {
			a := w.Handle(s.at, s.op, s.node, s.epoch)
			if a.Kind != s.kind || a.Holder != s.hold || a.Epoch != s.ep {
				t.Errorf("%s step %d (%s %s at %v): got %s holder=%q epoch=%d (%s), want %s %q %d", c.name, i, s.op, s.node, s.at, a.Kind, a.Holder, a.Epoch, a.Reason, s.kind, s.hold, s.ep)
			}
		}
	}
}

func TestWitness_RSW29_ChangedOnlyWhenTheHolderMoves(t *testing.T) {
	w := NewWitness(DefaultL, DefaultG, State{}, 0)
	if a := w.Handle(0, OpAcquire, "a", 0); !a.Changed {
		t.Error("first grant must ask for a save")
	}
	if a := w.Handle(200*ms, OpRenew, "a", 1); a.Changed {
		t.Error("a renewal must not write the state file every 200 ms")
	}
	if a := w.Handle(3*time.Second, OpAcquire, "b", 0); !a.Changed {
		t.Error("a new holder must ask for a save")
	}
}

func TestWitness_RSW29_RestartKeepsEpochAndIsConservative(t *testing.T) {
	// the witness died holding a at epoch 4; it comes back at monotonic offset 10 s
	st := State{Pair: "10", Holder: "a", Epoch: 4}
	cases := []struct {
		name string
		at   time.Duration
		node string
		kind string
		ep   uint64
	}{
		{"the old holder renews at once", 10 * time.Second, "a", KindGrant, 4},
		{"another node is held off for L+G from the start", 10*time.Second + 1400*ms, "b", KindRefuse, 4},
		{"another node is granted after L+G, epoch 5 not 1", 10*time.Second + 1500*ms, "b", KindGrant, 5},
	}
	for _, c := range cases {
		w := NewWitness(DefaultL, DefaultG, st, 10*time.Second)
		op, ep := OpAcquire, uint64(0)
		if c.node == "a" {
			op, ep = OpRenew, 4
		}
		a := w.Handle(c.at, op, c.node, ep)
		if a.Kind != c.kind || a.Epoch != c.ep {
			t.Errorf("%s: got %s epoch %d, want %s %d", c.name, a.Kind, a.Epoch, c.kind, c.ep)
		}
	}
	// no state: no promise, a first grant is immediate
	w := NewWitness(DefaultL, DefaultG, State{}, 10*time.Second)
	if a := w.Handle(10*time.Second, OpAcquire, "b", 0); a.Kind != KindGrant || a.Epoch != 1 {
		t.Errorf("a fresh witness must grant at once at epoch 1, got %s %d", a.Kind, a.Epoch)
	}
}

func TestState_RSW29_SaveLoadMode0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "w")
	p := filepath.Join(dir, "state.json")
	if st, err := LoadState(p); err != nil || st != (State{}) {
		t.Fatalf("missing file: %+v %v", st, err)
	}
	want := State{Pair: "10", Holder: "sa-a", Epoch: 9}
	if err := SaveState(p, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(p)
	if err != nil || got != want {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %v, want 0600", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %v, want 0700", fi.Mode().Perm())
	}
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(p); err == nil {
		t.Error("a corrupt state file must be an error, never an empty state (the epoch would go back)")
	}
}

// R-SW-32 (the lease part): in no interleaving do two nodes' leases overlap, whatever the witness clock's rate within what G covers.
// Node a holds the lease and goes silent (killed or cut off) after its last request at tLast; b asks every 10 ms. b's grant is on the witness
// clock; the real instant it happens is witnessTime/rate. a's lease ends at tLast+L on a's own clock (rate 1 here, the holder is the reference).
func TestWitness_RSW32_NoOverlapUnderClockRateSkew(t *testing.T) {
	for _, rate := range []float64{0.7, 0.8, 0.9, 1.0, 1.1, 1.25} {
		for _, tLast := range []time.Duration{0, 190 * ms, 777 * ms, 3 * time.Second} {
			// real time r; the witness clock reads r*rate
			w := NewWitness(DefaultL, DefaultG, State{}, 0)
			realOf := func(r time.Duration) time.Duration { return time.Duration(float64(r) * rate) }
			var h Holder = Holder{L: DefaultL}
			// a acquires at real 0, renews until tLast; the grant is received instantly
			for r := time.Duration(0); r <= tLast; r += 200 * ms {
				op, ep := OpAcquire, uint64(0)
				if r > 0 {
					op, ep = OpRenew, 1
				}
				if ans := w.Handle(realOf(r), op, "a", ep); ans.Kind == KindGrant {
					h.Granted(r)
				}
			}
			var bAt time.Duration = -1
			for r := tLast; r < tLast+5*time.Second; r += 10 * ms {
				if w.Handle(realOf(r), OpAcquire, "b", 0).Kind == KindGrant {
					bAt = r
					break
				}
			}
			if bAt < 0 {
				t.Errorf("rate %v tLast %v: b never got the lease", rate, tLast)
				continue
			}
			if h.Valid(bAt) {
				t.Errorf("rate %v tLast %v: b granted at %v while a's lease runs until %v", rate, tLast, bAt, h.until)
			}
		}
	}
}
