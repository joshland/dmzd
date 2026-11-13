// SPDX-License-Identifier: GPL-2.0-only

// Package drift measures the clock difference between the two nodes of an HA pair from the authenticated timestamps they already exchange (R-HA-34,
// Q-TIME-1 amendment 1). It is a pure function of (state, event, now) with an injected clock, in the spirit of R-HA-25: nothing here reads the system
// clock, opens a socket or logs.
//
// The offset is the peer's clock minus this node's, in seconds: positive means the peer is ahead. Every source (the signed request/response channel,
// every link-local heartbeat path) keeps its own smoothed value and its own alarm state; the guard raises AL-HA-31 when any source is raised.
package drift

import (
	"math"
	"sort"
)

// The named constants of R-HA-34. The 10 s replay window (ha.ReplayWindow) refuses frames beyond it; the alarm is raised well before that.
const (
	// RaiseAt is the smoothed offset (absolute, seconds) at which the error is raised.
	RaiseAt = 2.0
	// ClearBelow is the smoothed offset under which a raised error clears. RaiseAt - ClearBelow is the hysteresis: a drift that hovers around the
	// threshold does not make the alarm flap.
	ClearBelow = 1.0
	// Alpha is the weight of a new sample in the exponential smoothing.
	Alpha = 0.3
	// MinSamples is how many samples a source needs after it was (re)started before it can raise: one odd frame never raises.
	MinSamples = 3
	// StaleAfter is the age (seconds) after which a source with no new sample has no reading: the smoothed value is dropped and the next sample starts it
	// again. A raised error is kept while the source is silent (a peer so far off that its frames are refused falls silent too, and clearing then would
	// report the worst case as fixed); it clears when fresh samples are back under ClearBelow. A dead peer is the heartbeat's alarm, not this one.
	StaleAfter = 60.0
	// TruncBias is added to an offset measured from a whole-second timestamp: the peer's clock was somewhere in [ts, ts+1), its middle is ts+0.5.
	TruncBias = 0.5
)

// State is one source's smoothed offset.
type State struct {
	Have     bool    // at least one sample since the start
	Smoothed float64 // exponentially smoothed offset, seconds
	Last     float64 // the latest sample, seconds
	At       float64 // the clock time of the latest sample
	N        int     // samples since the start
	Raised   bool
}

// View is what a step reports.
type View struct {
	Fresh   bool    // the source has a reading that is not stale
	Offset  float64 // smoothed offset (0 when not Fresh)
	Last    float64 // latest raw sample
	Samples int
	Age     float64 // seconds since the latest sample
	Raised  bool
	Started bool // this step raised the error
	Ended   bool // this step cleared it
}

// Sample steps a source with a new offset measured at now.
func Sample(s State, offset, now float64) (State, View) {
	if s.Have && now-s.At > StaleAfter {
		s = State{Raised: s.Raised} // a long silence: start the reading again, the old value says nothing; the alarm waits for the new one
	}
	if !s.Have {
		s.Smoothed, s.Have = offset, true
	} else {
		s.Smoothed += Alpha * (offset - s.Smoothed)
	}
	s.Last, s.At = offset, now
	s.N++
	return judge(s, now)
}

// Tick steps a source with no new sample, at now: it may go stale (no reading, Fresh false). A raised error stays raised.
func Tick(s State, now float64) (State, View) {
	if s.Have && now-s.At > StaleAfter {
		return State{Raised: s.Raised}, View{Raised: s.Raised}
	}
	return judge(s, now)
}

func judge(s State, now float64) (State, View) {
	if !s.Have {
		return s, View{Raised: s.Raised}
	}
	was := s.Raised
	abs := math.Abs(s.Smoothed)
	switch {
	case !s.Raised && s.N >= MinSamples && abs >= RaiseAt:
		s.Raised = true
	case s.Raised && abs < ClearBelow:
		s.Raised = false
	}
	return s, View{Fresh: true, Offset: s.Smoothed, Last: s.Last, Samples: s.N, Age: now - s.At, Raised: s.Raised, Started: s.Raised && !was, Ended: was && !s.Raised}
}

// FromSeconds is the offset of a peer whose timestamp is the whole second ts, read at local time now (seconds): the truncation bias is corrected. For
// a request and response pair, now is the midpoint of the exchange (Exchange).
func FromSeconds(ts int64, now float64) float64 { return float64(ts) + TruncBias - now }

// Exchange is the offset from a request sent at t1 and answered at t2 (both on this node's clock) by a peer that stamped the answer with the whole
// second ts: the peer stamped it about halfway, so the one-way delay is corrected; rtt (t2 - t1) is returned for display, since it bounds the error
// together with the one-second truncation.
func Exchange(ts int64, t1, t2 float64) (offset, rtt float64) {
	return FromSeconds(ts, (t1+t2)/2), t2 - t1
}

// Tracker turns the views of several sources into edges of the pair's alarm, which is raised while any source is raised. It remembers only which
// sources it already reported as raised, so an edge is reported once.
type Tracker struct {
	raised map[string]bool
}

// Edge is a change of the alarm of one source.
type Edge struct {
	Source string
	Raised bool // false: cleared
	Offset float64
}

// Observe takes the current views by source name and returns the edges since the last call, in source order. A source that is no longer listed counts
// as cleared.
func (t *Tracker) Observe(views map[string]View) []Edge {
	if t.raised == nil {
		t.raised = map[string]bool{}
	}
	names := make([]string, 0, len(views))
	for n := range views {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Edge
	for _, n := range names {
		v := views[n]
		switch {
		case v.Raised && !t.raised[n]:
			t.raised[n] = true
			out = append(out, Edge{Source: n, Raised: true, Offset: v.Offset})
		case !v.Raised && t.raised[n]:
			delete(t.raised, n)
			out = append(out, Edge{Source: n, Offset: v.Offset})
		}
	}
	var gone []string
	for n := range t.raised {
		if _, ok := views[n]; !ok {
			gone = append(gone, n)
		}
	}
	sort.Strings(gone)
	for _, n := range gone {
		delete(t.raised, n)
		out = append(out, Edge{Source: n})
	}
	return out
}

// Active lists the sources the alarm is raised for, sorted.
func (t *Tracker) Active() []string {
	var out []string
	for n := range t.raised {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
