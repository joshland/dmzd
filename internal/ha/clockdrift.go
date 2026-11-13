// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"fmt"
	"math"
	"sort"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/drift"
)

// The guard's use of the clock-drift measure (R-HA-34, Q-TIME-1 amendment 1). Two kinds of source, each with its own smoothed offset and alarm:
//
//   - "channel": the signed request/response of the peer API (`GET /state`, every tick, in every pair). The answer is stamped by the peer and bound to
//     the request's nonce, so the offset is corrected for the one-way delay (drift.Exchange) and cannot be a replay.
//   - "ll:<iface>": every authenticated frame of a link-local heartbeat path (ll.Path.Drift), one source per path (shared-WAN link-local mode).
//
// The alarm AL-HA-31 is raised for a source whose smoothed offset reaches drift.RaiseAt and cleared below drift.ClearBelow.

// AlarmClockDrift is the alert id of a peer clock that differs from this node's by more than the threshold (R-HA-34).
const AlarmClockDrift = "AL-HA-31"

// driftObs is the guard's drift state; the guard calls it under its own lock.
type driftObs struct {
	channel drift.State
	rtt     float64 // the round trip of the latest channel reading
	tracker drift.Tracker
	views   map[string]drift.View
}

// noteChannel records the reading of one signed answer.
func (g *Guard) noteChannel(tm *Timing) {
	if tm == nil {
		return
	}
	off, rtt := drift.Exchange(tm.Stamp, tm.T1, tm.T2)
	g.mu.Lock()
	g.drift.channel, _ = drift.Sample(g.drift.channel, off, tm.T2)
	g.drift.rtt = rtt
	g.mu.Unlock()
}

// driftStep takes the views of every source at now, updates the alarm and returns the log lines of its edges. ll is the link-local paths' state.
func (g *Guard) driftStep(now float64, ll []LLState) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var cv drift.View
	g.drift.channel, cv = drift.Tick(g.drift.channel, now)
	views := map[string]drift.View{}
	if cv.Fresh || cv.Raised {
		views["channel"] = cv
	}
	for _, l := range ll {
		if l.Drift.Fresh || l.Drift.Raised {
			views["ll:"+l.Iface] = l.Drift
		}
	}
	g.drift.views = views
	var ev []string
	for _, e := range g.drift.tracker.Observe(views) {
		if e.Raised {
			ev = append(ev, fmt.Sprintf("alarm %s raised: the peer's clock is %+.1f s from this node's (%s); a pair's clocks must agree, and frames are refused beyond %d s (R-HA-34)",
				AlarmClockDrift, e.Offset, e.Source, ReplayWindow))
		} else {
			ev = append(ev, fmt.Sprintf("alarm %s cleared: the peer's clock agrees with this node's again (%s)", AlarmClockDrift, e.Source))
		}
	}
	return ev
}

// driftReport is the "clock" object of the status file: nil until there is a reading.
func (g *Guard) driftReport() any {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.drift.views) == 0 {
		return nil
	}
	names := make([]string, 0, len(g.drift.views))
	for n := range g.drift.views {
		names = append(names, n)
	}
	sort.Strings(names)
	srcs := make([]any, 0, len(names))
	worst := 0.0
	for _, n := range names {
		v := g.drift.views[n]
		if math.Abs(v.Offset) > math.Abs(worst) {
			worst = v.Offset
		}
		o := obj{{"source", n}, {"offset", round3(v.Offset)}, {"last", round3(v.Last)}, {"samples", v.Samples}, {"age", round1(v.Age)}, {"fresh", v.Fresh}, {"raised", v.Raised}}
		if n == "channel" {
			o = append(o, kv{"rtt", round3(g.drift.rtt)})
		}
		srcs = append(srcs, o)
	}
	alarms := []any{}
	for _, n := range g.drift.tracker.Active() {
		alarms = append(alarms, obj{{"id", AlarmClockDrift}, {"subject", n}})
	}
	return obj{{"offset", round3(worst)}, {"raise_at", drift.RaiseAt}, {"clear_below", drift.ClearBelow}, {"sources", srcs}, {"alarms", alarms}}
}

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }
