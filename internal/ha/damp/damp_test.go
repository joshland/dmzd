// SPDX-License-Identifier: GPL-2.0-only

package damp

import (
	"math"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)

func sec(n float64) time.Duration { return time.Duration(n * float64(time.Second)) }

// flapper drives one State with a fake clock.
type flapper struct {
	t  *testing.T
	p  Params
	s  State
	at time.Time
}

func newFlapper(t *testing.T, p Params) *flapper {
	return &flapper{t: t, p: p, s: New(true, t0), at: t0}
}

func (f *flapper) at_(d time.Duration, ev Event) View {
	f.at = t0.Add(d)
	var v View
	f.s, v = Step(f.p, f.s, ev, f.at)
	return v
}

// flap runs n drops: down at k*period for downFor, then up; it returns the view right after each Down.
func (f *flapper) flap(n int, period, downFor time.Duration) []View {
	var out []View
	for k := 0; k < n; k++ {
		out = append(out, f.at_(time.Duration(k)*period, Down))
		f.at_(time.Duration(k)*period+downFor, Up)
	}
	return out
}

func params(halfLife float64) Params {
	return Params{Penalty: 1000, Suppress: 2000, Reuse: 1000, HalfLife: sec(halfLife), HoldUp: sec(1)}
}

// TestFlapDamping_RHA25_SuppressionPoint: the n-th drop at which a periodic flap is suppressed, or 0 for never (R-HA-25 rules 4 and 5).
func TestFlapDamping_RHA25_SuppressionPoint(t *testing.T) {
	cases := []struct {
		name     string
		p        Params
		period   time.Duration
		downFor  time.Duration
		drops    int
		suppress int // 1-based drop at which Flapping first holds; 0 never
	}{
		{"1s drop every 10s, 5s half-life: settles near 333, never damped", params(5), sec(10), sec(1), 30, 0},
		{"1s drop every 10s, 30s half-life: third flap", params(30), sec(10), sec(1), 10, 3},
		{"1s drop every 10s, wan default: third flap", Defaults(ClassWAN), sec(10), sec(1), 10, 3},
		{"2s flap (2s down, 2s up), heartbeat default: third drop", Defaults(ClassHeartbeat), sec(4), sec(2), 10, 3},
		{"2s flap, ha_link default: third drop", Defaults(ClassHALink), sec(4), sec(2), 10, 3},
		{"2s flap, overlay default: third drop", Defaults(ClassOverlay), sec(4), sec(2), 10, 3},
		{"2s flap, wan default: third drop", Defaults(ClassWAN), sec(4), sec(2), 10, 3},
		{"one drop a minute, heartbeat default: never", Defaults(ClassHeartbeat), sec(60), sec(1), 30, 0},
		{"period just above half-life never reaches suppress", params(10), sec(10.5), sec(1), 200, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.p.Validate(); err != nil {
				t.Fatal(err)
			}
			f := newFlapper(t, c.p)
			got := 0
			for i, v := range f.flap(c.drops, c.period, c.downFor) {
				if v.Flapping && got == 0 {
					got = i + 1
				}
				if v.DampedUp {
					t.Fatalf("drop %d: a Down left DampedUp true", i+1)
				}
			}
			if got != c.suppress {
				t.Fatalf("suppressed at drop %d, want %d", got, c.suppress)
			}
		})
	}
}

// TestFlapDamping_RHA25_SteadyState: the documented steady-state formula 1000 f/(1-f) is what the damper settles at (R-HA-25 rule 5).
func TestFlapDamping_RHA25_SteadyState(t *testing.T) {
	cases := []struct{ halfLife, period float64 }{{5, 10}, {30, 10}, {10, 4}}
	for _, c := range cases {
		p := params(c.halfLife)
		p.MaxSuppress = 100 * p.HalfLife // out of the way
		f := newFlapper(t, p)
		f.flap(400, sec(c.period), sec(1))
		// just before the next down
		_, v := Step(p, f.s, Tick, t0.Add(400*sec(c.period)))
		fr := math.Exp2(-c.period / c.halfLife)
		want := 1000 * fr / (1 - fr)
		if math.Abs(v.Penalty-want) > 1 {
			t.Errorf("half-life %v period %v: penalty %.1f, want %.1f", c.halfLife, c.period, v.Penalty, want)
		}
	}
	// The owner's figure: ~330 for a 5 s half-life and a drop every 10 s.
	fr := math.Exp2(-10.0 / 5.0)
	if got := 1000 * fr / (1 - fr); math.Round(got) != 333 {
		t.Errorf("steady state %v, want 333", got)
	}
}

// TestFlapDamping_RHA25_DownIsNeverDelayed: a real down while suppressed, and a down in any state, is reported at once (rule 1).
func TestFlapDamping_RHA25_DownIsNeverDelayed(t *testing.T) {
	f := newFlapper(t, Defaults(ClassHeartbeat))
	f.flap(3, sec(4), sec(2)) // suppressed after the third drop
	v := f.at_(sec(8)+sec(2), Tick)
	if !v.Flapping || v.DampedUp || !v.RawUp {
		t.Fatalf("after three flaps raw up: want flapping, not damped up, raw up: %+v", v)
	}
	v = f.at_(sec(11), Down) // a real failure while suppressed
	if v.RawUp || v.DampedUp || !v.Flapping {
		t.Fatalf("a down during suppression: %+v", v)
	}
	// And from a trusted up with no penalty at all.
	g := newFlapper(t, Defaults(ClassWAN))
	v = g.at_(sec(100), Down)
	if v.DampedUp || !v.DampedChanged || v.RawUp {
		t.Fatalf("a plain down must flip DampedUp at once: %+v", v)
	}
}

// TestFlapDamping_RHA25_OnePenaltyPerTransition: repeated Down events and ticks while down earn nothing (rule 2).
func TestFlapDamping_RHA25_OnePenaltyPerTransition(t *testing.T) {
	f := newFlapper(t, Defaults(ClassHeartbeat))
	f.at_(0, Down)
	for i := 1; i <= 50; i++ {
		f.at_(time.Duration(i)*sec(0.01), Down)
		f.at_(time.Duration(i)*sec(0.01), Tick)
	}
	if f.s.Flaps != 1 {
		t.Fatalf("flaps %d, want 1", f.s.Flaps)
	}
	if f.s.Penalty > 1000.0001 {
		t.Fatalf("penalty %.2f after one physical down", f.s.Penalty)
	}
	// Repeated Up while up changes nothing either.
	f.at_(sec(1), Up)
	before := f.s.UpSince
	f.at_(sec(1.5), Up)
	if f.s.UpSince != before {
		t.Fatal("a repeated Up moved the hold-up clock")
	}
}

// TestFlapDamping_RHA25_HoldUp: B's entry condition: a raw up counts only after HoldUp, and a drop inside it restarts it (rule 3).
func TestFlapDamping_RHA25_HoldUp(t *testing.T) {
	p := Defaults(ClassHeartbeat) // hold-up 3 s
	f := newFlapper(t, p)
	f.at_(0, Down)
	v := f.at_(sec(1), Up)
	if v.DampedUp || v.HoldUpLeft != sec(3) || v.NextCheck() != sec(3) {
		t.Fatalf("at up: %+v", v)
	}
	if v = f.at_(sec(3.9), Tick); v.DampedUp || v.HoldUpLeft != sec(0.1) {
		t.Fatalf("inside the hold-up: %+v", v)
	}
	if v = f.at_(sec(4), Tick); !v.DampedUp || !v.DampedChanged {
		t.Fatalf("after the hold-up: %+v", v)
	}
	// A glitch inside the hold-up restarts it and earns one penalty, not suppression.
	f.at_(sec(10), Down)
	f.at_(sec(10.2), Up)
	if v = f.at_(sec(12), Tick); v.DampedUp {
		t.Fatalf("hold-up restarted at 10.2 s, trusted at 12 s: %+v", v)
	}
	if v = f.at_(sec(13.3), Tick); !v.DampedUp || v.Flapping {
		t.Fatalf("after the second hold-up: %+v", v)
	}
}

// TestFlapDamping_RHA25_MaxSuppressBounded: however hard it flaps, release after the link is stable is within MaxSuppress plus the hold-up (rule 4).
func TestFlapDamping_RHA25_MaxSuppressBounded(t *testing.T) {
	for _, c := range []Class{ClassHeartbeat, ClassHALink, ClassOverlay, ClassWAN} {
		t.Run(string(c), func(t *testing.T) {
			p := Defaults(c)
			f := newFlapper(t, p)
			f.flap(500, sec(0.2), sec(0.1)) // 500 fast flaps: unclamped, the penalty would be astronomical
			last := f.at
			if f.s.Penalty > p.Ceiling()*(1+1e-9) {
				t.Fatalf("penalty %.0f above the ceiling %.0f", f.s.Penalty, p.Ceiling())
			}
			// stable from here: Up was the last event
			v := f.at_(last.Sub(t0)+sec(0.001), Tick)
			if !v.Flapping || v.TimeToReuse > p.maxSuppress()+time.Millisecond {
				t.Fatalf("time to reuse %v exceeds max-suppress %v", v.TimeToReuse, p.maxSuppress())
			}
			release := time.Duration(0)
			for d := time.Duration(0); d <= 2*p.maxSuppress(); d += 100 * time.Millisecond {
				v = f.at_(last.Sub(t0)+d, Tick)
				if !v.Flapping && v.DampedUp {
					release = d
					break
				}
			}
			if release == 0 {
				t.Fatal("never released")
			}
			if limit := p.maxSuppress() + p.HoldUp + 200*time.Millisecond; release > limit {
				t.Fatalf("released after %v, bound %v", release, limit)
			}
		})
	}
}

// TestFlapDamping_RHA25_ReuseAndReport: raw and damped are separate, and TimeToReuse is right (rule 6).
func TestFlapDamping_RHA25_ReuseAndReport(t *testing.T) {
	p := params(30)
	f := newFlapper(t, p)
	vs := f.flap(3, sec(10), sec(1))
	v := vs[2]
	if !v.Flapping || v.FlapStarted != true || v.Flaps != 3 {
		t.Fatalf("third drop: %+v", v)
	}
	v = f.at_(sec(21), Tick) // raw up (up at 21), suppressed
	if !v.RawUp || v.DampedUp || !v.Flapping {
		t.Fatalf("raw up while suppressed: %+v", v)
	}
	want := time.Duration(float64(p.HalfLife) * math.Log2(v.Penalty/1000))
	if v.TimeToReuse != want || v.TimeToReuse <= 0 {
		t.Fatalf("time to reuse %v, want %v", v.TimeToReuse, want)
	}
	// Just before and just after the predicted release.
	if v = f.at_(sec(21)+want-sec(0.5), Tick); !v.Flapping {
		t.Fatal("released early")
	}
	if v = f.at_(sec(21)+want+sec(0.01), Tick); v.Flapping || !v.FlapEnded {
		t.Fatalf("not released at the predicted time: %+v", v)
	}
	if v = f.at_(sec(21)+want+sec(1.1), Tick); !v.DampedUp {
		t.Fatalf("not trusted after release and hold-up: %+v", v)
	}
}

// TestParams_RHA25_Validate covers the defaults and the refusals.
func TestParams_RHA25_Validate(t *testing.T) {
	for _, c := range []Class{ClassHeartbeat, ClassHALink, ClassOverlay, ClassWAN, "unknown"} {
		p := Defaults(c)
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", c, err)
		}
		if p.MaxSuppress != 4*p.HalfLife {
			t.Errorf("%s: max-suppress %v, want four half-lives", c, p.MaxSuppress)
		}
	}
	bad := map[string]Params{
		"zero half-life":     {Penalty: 1000, Suppress: 2000, Reuse: 1000},
		"suppress<=reuse":    {Penalty: 1000, Suppress: 1000, Reuse: 1000, HalfLife: sec(5)},
		"cap below suppress": {Penalty: 1000, Suppress: 2000, Reuse: 1000, HalfLife: sec(5), MaxSuppress: sec(2)},
		"no penalty":         {Suppress: 2000, Reuse: 1000, HalfLife: sec(5)},
	}
	for name, p := range bad {
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestAllPathsFailSafe_RHA25 is rule 7: no promotion on suppressed data.
func TestAllPathsFailSafe_RHA25(t *testing.T) {
	up := View{RawUp: true, DampedUp: true}
	down := View{}
	supp := View{RawUp: true, Flapping: true}
	suppDown := View{Flapping: true}
	hold := View{RawUp: true}
	cases := []struct {
		name  string
		views []View
		want  FailSafe
	}{
		{"no paths", nil, FailSafe{}},
		{"one trusted path", []View{down, up, supp}, FailSafe{}},
		{"all suppressed", []View{supp, suppDown}, FailSafe{Active: true, Alarm: true}},
		{"one suppressed, others plainly down", []View{down, suppDown}, FailSafe{Active: true, Alarm: true}},
		{"all plainly down is a real loss", []View{down, down}, FailSafe{}},
		{"hold-up only: wait, no alarm", []View{down, hold}, FailSafe{Active: true}},
	}
	for _, c := range cases {
		if got := AllPathsFailSafe(c.views); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestStep_RHA25_PureAndClockSafe: Step does not mutate its argument and a clock that goes back passes no time (rule 9).
func TestStep_RHA25_PureAndClockSafe(t *testing.T) {
	p := Defaults(ClassHeartbeat)
	s := New(true, t0)
	s1, _ := Step(p, s, Down, t0.Add(sec(5)))
	if s != New(true, t0) {
		t.Fatal("Step changed its argument")
	}
	s2, _ := Step(p, s1, Tick, t0.Add(sec(1))) // earlier than s1.At
	if s2.Penalty != s1.Penalty || !s2.At.Equal(s1.At) {
		t.Fatalf("clock going back changed state: %+v vs %+v", s2, s1)
	}
}
