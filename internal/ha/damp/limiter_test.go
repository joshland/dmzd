// SPDX-License-Identifier: GPL-2.0-only

package damp

import (
	"testing"
	"time"
)

// TestRoleRate_RHA30_TripsAndCoolsDown is the limit itself: N changes in the window trip it, a trip holds until the cool-down, and the window slides.
func TestRoleRate_RHA30_TripsAndCoolsDown(t *testing.T) {
	p := LimiterParams{N: 3, Window: 10 * time.Minute, Cooldown: 20 * time.Minute}
	min := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Minute) }
	s := LimiterState{}
	var tripped bool
	for i, at := range []int{0, 4, 9} {
		s, tripped = Record(p, s, min(at))
		if tripped != (i == 2) {
			t.Fatalf("change %d: tripped %v", i+1, tripped)
		}
	}
	_, v := Check(p, s, min(10))
	if v.Allowed || !v.Tripped || !v.Until.Equal(min(29)) {
		t.Fatalf("while tripped: %+v", v)
	}
	if _, v = Check(p, s, min(28)); v.Allowed {
		t.Fatal("allowed before the cool-down ended")
	}
	s2, v := Check(p, s, min(29))
	if !v.Allowed || s2.Tripped() || len(s2.Changes) != 0 {
		t.Fatalf("after the cool-down: %+v %+v", s2, v)
	}
	// A change while tripped does not extend it.
	s3, tr := Record(p, s, min(15))
	if tr || !s3.TrippedAt.Equal(min(9)) {
		t.Fatalf("recording while tripped: %+v %v", s3, tr)
	}
	// The window slides: changes at 0, 4 and then 11 are only two inside the window.
	s = LimiterState{}
	for _, at := range []int{0, 4, 11} {
		if s, tripped = Record(p, s, min(at)); tripped {
			t.Fatalf("tripped at minute %d with two changes in the window", at)
		}
	}
	// The operator reset clears a trip.
	s, _ = Record(p, LimiterState{Changes: []time.Time{min(0), min(1)}}, min(2))
	if r := Reset(); !s.Tripped() || r.Tripped() || len(r.Changes) != 0 {
		t.Fatalf("reset: %+v", r)
	}
	if _, v = Check(p, Reset(), min(2)); !v.Allowed {
		t.Fatal("not allowed after reset")
	}
}

// TestRoleRate_RHA30_PersistentFlapTrips: a flapping path that damping cannot hold (a long period, so a role change on every transition) trips
// the limit within the default window, and stops initiating after that (the rig assertion of at most N changes).
func TestRoleRate_RHA30_PersistentFlapTrips(t *testing.T) {
	lp := DefaultLimiter()
	if err := lp.Validate(); err != nil {
		t.Fatal(err)
	}
	dp := Defaults(ClassHeartbeat)
	ds := New(true, t0)
	ls := LimiterState{}
	changes, refused := 0, 0
	trippedAt := time.Time{}
	// 90 s period: well outside the damper (half-life 10 s), so each Down is a decision input that would move the role.
	for k := 0; k < 12; k++ {
		now := t0.Add(time.Duration(k) * 90 * time.Second)
		var v View
		ds, v = Step(dp, ds, Down, now)
		if v.Flapping {
			t.Fatalf("a 90 s flap must not be damped at drop %d", k+1)
		}
		var ver LimiterVerdict
		ls, ver = Check(lp, ls, now)
		if ver.Allowed {
			var tr bool
			ls, tr = Record(lp, ls, now)
			changes++
			if tr {
				trippedAt = now
			}
		} else {
			refused++
		}
		ds, _ = Step(dp, ds, Up, now.Add(30*time.Second))
	}
	if changes != lp.N || trippedAt.IsZero() || refused != 12-lp.N {
		t.Fatalf("changes %d (want %d), refused %d, trippedAt %v", changes, lp.N, refused, trippedAt)
	}
}

// TestRoleRate_RHA30_Persists: the counter survives a restart; a damper state is deliberately not serialised.
func TestRoleRate_RHA30_Persists(t *testing.T) {
	p := DefaultLimiter()
	s := LimiterState{}
	for i := 0; i < p.N; i++ {
		s, _ = Record(p, s, t0.Add(time.Duration(i)*time.Minute))
	}
	b, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	r, err := UnmarshalLimiter(b)
	if err != nil {
		t.Fatal(err)
	}
	_, v := Check(p, r, t0.Add(5*time.Minute))
	if v.Allowed || !v.Tripped || len(r.Changes) != p.N {
		t.Fatalf("restored state: %+v %+v", r, v)
	}
	if _, err := UnmarshalLimiter([]byte("{")); err == nil {
		t.Fatal("garbage accepted")
	}
	// A clock that went back across the restart clamps the future entries to now: they still count.
	if _, v = Check(p, r, t0.Add(-time.Hour)); v.Allowed {
		t.Fatal("a clock step back released the trip")
	}
}

func TestLimiterParams_RHA30_Validate(t *testing.T) {
	for _, p := range []LimiterParams{{}, {N: 0, Window: time.Minute, Cooldown: time.Minute}, {N: 2, Cooldown: time.Minute}, {N: 2, Window: time.Minute}} {
		if p.Validate() == nil {
			t.Errorf("%+v accepted", p)
		}
	}
}
