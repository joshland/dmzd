// SPDX-License-Identifier: GPL-2.0-only

package mwan

import "time"

// State is a member's health (R-MWAN-6).
type State string

const (
	Unknown State = "unknown"
	Up      State = "up"
	Down    State = "down"
)

// Tracker is one member's state machine (R-MWAN-6). It is fed one observation per probe round: whether any target answered, and whether the link
// has carrier. A member is up while some target answered within DownAfter; down when none has for DownAfter; a down member comes back after answers for
// UpAfter without a gap longer than DownAfter. No carrier is down at once. Before its first verdict it is Unknown.
type Tracker struct {
	Check   Check
	state   State
	start   time.Time // the first observation
	lastOK  time.Time // the last answer
	runFrom time.Time // the start of the current unbroken run of answers
	since   time.Time // when the state last changed
}

// NewTracker starts a tracker at now.
func NewTracker(c Check, now time.Time) *Tracker {
	return &Tracker{Check: c, state: Unknown, start: now, since: now}
}

// State is the current state and when it began.
func (t *Tracker) State() (State, time.Time) { return t.state, t.since }

// Observe records one round at now and returns the state after it.
func (t *Tracker) Observe(now time.Time, answered, carrier bool) State {
	if answered && carrier {
		if t.lastOK.IsZero() || now.Sub(t.lastOK) > t.Check.DownAfter {
			t.runFrom = now
		}
		t.lastOK = now
	}
	next := t.state
	switch {
	case !carrier:
		next, t.runFrom = Down, time.Time{}
	case t.state == Unknown && answered:
		next = Up
	case t.state == Unknown && now.Sub(t.start) >= t.Check.DownAfter:
		next = Down
	case t.state == Up && (t.lastOK.IsZero() || now.Sub(t.lastOK) > t.Check.DownAfter):
		next = Down
	case t.state == Down && !t.runFrom.IsZero() && now.Sub(t.lastOK) <= t.Check.DownAfter && now.Sub(t.runFrom) >= t.Check.UpAfter:
		next = Up
	}
	if next != t.state {
		t.state, t.since = next, now
	}
	return t.state
}

// Counts says whether the choice counts the member as up (R-MWAN-6): Unknown counts as up for the WAN (index 0), as down for an uplink.
func Counts(s State, index int) bool { return s == Up || s == Unknown && index == 0 }
