// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"testing"
	"time"
)

const ms = time.Millisecond

func TestLease_RSW25_HolderEndsAtSendPlusL(t *testing.T) {
	cases := []struct {
		name  string
		send  time.Duration
		now   time.Duration
		valid bool
	}{
		{"just after send", 100 * ms, 101 * ms, true},
		{"one ms before end", 100 * ms, 1099 * ms, true},
		{"at end", 100 * ms, 1100 * ms, false},
		{"after end", 100 * ms, 5000 * ms, false},
	}
	for _, c := range cases {
		h := Holder{L: DefaultL}
		h.Granted(c.send)
		if got := h.Valid(c.now); got != c.valid {
			t.Errorf("%s: Valid(%v) = %v, want %v", c.name, c.now, got, c.valid)
		}
	}
	if (&Holder{L: DefaultL}).Valid(0) {
		t.Error("a holder with no grant must not be valid")
	}
}

func TestLease_RSW25_OldGrantNeverShortens(t *testing.T) {
	h := Holder{L: DefaultL}
	h.Granted(500 * ms)
	h.Granted(200 * ms) // late grant of an older request
	if got := h.Remaining(600 * ms); got != 900*ms {
		t.Errorf("Remaining = %v, want 900ms", got)
	}
}

func TestLease_RSW25_GrantorPromiseEndsAtGrantPlusLPlusG(t *testing.T) {
	g := Grantor{L: DefaultL, G: DefaultG}
	if g.PromiseRunning(0) {
		t.Error("no promise before a grant")
	}
	g.Grant(1000 * ms)
	if end, ok := g.PromiseEnds(); !ok || end != 2500*ms {
		t.Errorf("PromiseEnds = %v %v, want 2500ms", end, ok)
	}
	if !g.PromiseRunning(2499 * ms) {
		t.Error("promise must run until L+G after the grant")
	}
	if g.PromiseRunning(2500 * ms) {
		t.Error("promise must have ended at L+G")
	}
}

// R-SW-25: the grant is made after the send, so the holder always stops first,
// by at least G, for any send-to-grant delay.
func TestLease_RSW25_HolderStopsBeforeGrantor(t *testing.T) {
	for _, delay := range []time.Duration{0, 1 * ms, 50 * ms, 400 * ms} {
		h := Holder{L: DefaultL}
		g := Grantor{L: DefaultL, G: DefaultG}
		send := 1000 * ms
		h.Granted(send)
		g.Grant(send + delay)
		for now := send; now < send+3*time.Second; now += ms {
			if h.Valid(now) && !g.PromiseRunning(now) {
				t.Fatalf("delay %v: holder valid at %v while the promise had ended", delay, now)
			}
		}
	}
}

// R-SW-26 (planned): the predicate a standby will consult before the MASTER pivot.
func TestLease_RSW26_PromiseBlocksTakeoverUntilItEnds(t *testing.T) {
	g := Grantor{L: DefaultL, G: DefaultG}
	g.Grant(0)
	for _, c := range []struct {
		now     time.Duration
		blocked bool
	}{{1 * ms, true}, {1499 * ms, true}, {1500 * ms, false}} {
		if got := g.PromiseRunning(c.now); got != c.blocked {
			t.Errorf("now %v: blocked = %v, want %v", c.now, got, c.blocked)
		}
	}
}
