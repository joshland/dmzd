// SPDX-License-Identifier: GPL-2.0-only

package drift

import (
	"math"
	"testing"
)

// TestSample_RHA34_RaiseAndClearWithHysteresis: a skewed peer raises after MinSamples once the smoothed offset reaches RaiseAt, stays raised between
// ClearBelow and RaiseAt, and clears only below ClearBelow. The clock is the test's own.
func TestSample_RHA34_RaiseAndClearWithHysteresis(t *testing.T) {
	type step struct {
		off     float64
		raised  bool
		started bool
		ended   bool
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{"in step peer never raises", []step{{0.1, false, false, false}, {-0.2, false, false, false}, {0.3, false, false, false}, {0, false, false, false}}},
		{"one odd frame does not raise", []step{{0, false, false, false}, {9, false, false, false}, {0, false, false, false}, {0, false, false, false}}},
		{"skewed 5 s raises on the third sample", []step{{5, false, false, false}, {5, false, false, false}, {5, true, true, false}, {5, true, false, false}}},
		{"skewed just under the threshold never raises", []step{{1.9, false, false, false}, {1.9, false, false, false}, {1.9, false, false, false}, {1.9, false, false, false}}},
		{"between the two thresholds stays raised", []step{{5, false, false, false}, {5, false, false, false}, {5, true, true, false}, {1.5, true, false, false}, {1.5, true, false, false}, {1.5, true, false, false}, {1.5, true, false, false}, {1.5, true, false, false}, {1.5, true, false, false}, {1.5, true, false, false}, {1.5, true, false, false}}},
		{"back in step clears", []step{{5, false, false, false}, {5, false, false, false}, {5, true, true, false}, {0, true, false, false}, {0, true, false, false}, {0, true, false, false}, {0, true, false, false}, {0, false, false, true}}},
		{"negative drift counts the same", []step{{-5, false, false, false}, {-5, false, false, false}, {-5, true, true, false}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s State
			now := 1000.0
			for i, st := range tc.steps {
				var v View
				s, v = Sample(s, st.off, now)
				if v.Raised != st.raised || v.Started != st.started || v.Ended != st.ended {
					t.Fatalf("step %d (offset %.1f): raised %v started %v ended %v, want %v %v %v (smoothed %.2f)", i, st.off, v.Raised, v.Started, v.Ended, st.raised, st.started, st.ended, v.Offset)
				}
				now++
			}
		})
	}
}

// TestSample_RHA34_ThresholdIsWellBelowTheReplayWindow: the alarm threshold is under half of the 10 s the frames are dropped at, and the hysteresis is real.
func TestSample_RHA34_ThresholdIsWellBelowTheReplayWindow(t *testing.T) {
	if RaiseAt > 10.0/2 || ClearBelow >= RaiseAt || ClearBelow <= 0 {
		t.Fatalf("RaiseAt %v, ClearBelow %v: want 0 < ClearBelow < RaiseAt <= 5", RaiseAt, ClearBelow)
	}
}

// TestSample_RHA34_StaleSourceKeepsTheAlarmUntilFreshSamplesClearIt: a silent source has no reading but a raised error stays (the worst skew silences the
// channel); the next samples start a new reading, which must be back under ClearBelow to clear.
func TestSample_RHA34_StaleSourceKeepsTheAlarmUntilFreshSamplesClearIt(t *testing.T) {
	var s State
	var v View
	for i := 0; i < 4; i++ {
		s, v = Sample(s, 6, float64(100+i))
	}
	if !v.Raised {
		t.Fatal("not raised after four skewed samples")
	}
	s, v = Tick(s, 103+StaleAfter+1)
	if !v.Raised || v.Fresh || v.Ended {
		t.Fatalf("a stale raised source must stay raised and say it has no reading: %+v", v)
	}
	s, v = Sample(s, 6, 400)
	if !v.Raised || v.Samples != 1 || v.Started {
		t.Fatalf("still skewed after the silence: %+v", v)
	}
	for i := 401; i <= 407; i++ {
		s, v = Sample(s, 0.1, float64(i))
	}
	if v.Raised || v.Samples < 3 {
		t.Fatalf("an in-step peer must clear the alarm: %+v", v)
	}
	// a quiet source never raised stays quiet through a silence
	var q State
	q, _ = Sample(q, 0.1, 10)
	_, v = Tick(q, 10+StaleAfter+5)
	if v.Raised || v.Fresh {
		t.Fatalf("quiet stale source: %+v", v)
	}
}

// TestSample_RHA34_PureAndClockSafe: the same events give the same state, and a clock that runs backwards does not panic or raise.
func TestSample_RHA34_PureAndClockSafe(t *testing.T) {
	run := func() State {
		var s State
		for i, o := range []float64{3, 3, 3, 0.5, 0.5} {
			s, _ = Sample(s, o, float64(10-i)) // the clock goes backwards
		}
		return s
	}
	if a, b := run(), run(); a != b {
		t.Fatalf("not deterministic: %+v vs %+v", a, b)
	}
}

// TestExchange_RHA34_OffsetCorrectedForDelayAndTruncation: the measure of a request/response pair against a peer with a known skew, with the peer's
// stamp truncated to whole seconds. The error stays within half a second plus half the round trip.
func TestExchange_RHA34_OffsetCorrectedForDelayAndTruncation(t *testing.T) {
	tests := []struct {
		name     string
		skew     float64 // the peer's clock minus ours
		t1, rtt  float64
		wantWith float64
	}{
		{"in step", 0, 1000.10, 0.002, 0},
		{"peer 3 s ahead", 3, 1000.40, 0.004, 3},
		{"peer 3 s behind", -3, 1000.90, 0.004, -3},
		{"peer 7 s ahead, slow link", 7, 1000.55, 0.200, 7},
		{"peer 12 s ahead (frames are refused beyond 10 s)", 12, 1000.01, 0.002, 12},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			peerAtAnswer := tc.t1 + tc.rtt/2 + tc.skew // the peer stamps halfway
			ts := int64(math.Floor(peerAtAnswer))
			off, rtt := Exchange(ts, tc.t1, tc.t1+tc.rtt)
			if math.Abs(off-tc.wantWith) > 0.5+tc.rtt/2 {
				t.Fatalf("offset %.3f, want %.1f within %.3f", off, tc.wantWith, 0.5+tc.rtt/2)
			}
			if math.Abs(rtt-tc.rtt) > 1e-9 {
				t.Fatalf("rtt %v, want %v", rtt, tc.rtt)
			}
		})
	}
}

// TestFromSeconds_RHA34_UnbiasedOverASecond: sampled at every phase of the second, the corrected offset of an in-step peer averages to zero.
func TestFromSeconds_RHA34_UnbiasedOverASecond(t *testing.T) {
	sum, n := 0.0, 0
	for ms := 0; ms < 1000; ms++ {
		now := 5000 + float64(ms)/1000
		sum += FromSeconds(int64(math.Floor(now)), now) // delay 0, no skew
		n++
	}
	if m := sum / float64(n); math.Abs(m) > 0.001 {
		t.Fatalf("mean offset of an in-step peer is %.4f s, want 0", m)
	}
}

// TestTracker_RHA34_EdgesOncePerSource: an alarm edge is reported once, per source; a source that disappears counts as cleared.
func TestTracker_RHA34_EdgesOncePerSource(t *testing.T) {
	var tr Tracker
	if e := tr.Observe(map[string]View{"channel": {Fresh: true}}); len(e) != 0 {
		t.Fatalf("edges on a quiet start: %v", e)
	}
	raised := map[string]View{"channel": {Fresh: true, Raised: true, Offset: 4}, "ll:ens20": {Fresh: true, Offset: 0.2}}
	e := tr.Observe(raised)
	if len(e) != 1 || e[0].Source != "channel" || !e[0].Raised {
		t.Fatalf("raise edge: %v", e)
	}
	if e := tr.Observe(raised); len(e) != 0 {
		t.Fatalf("the same raise reported twice: %v", e)
	}
	if a := tr.Active(); len(a) != 1 || a[0] != "channel" {
		t.Fatalf("active %v", a)
	}
	e = tr.Observe(map[string]View{})
	if len(e) != 1 || e[0].Raised || e[0].Source != "channel" {
		t.Fatalf("a vanished source must clear: %v", e)
	}
}
