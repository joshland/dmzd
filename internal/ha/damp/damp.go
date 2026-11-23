// SPDX-License-Identifier: GPL-2.0-only

// Package damp is the flap damper of Q-HA-16 (R-HA-25) and the role-change rate limiter (R-HA-30).
//
// The damper is route-flap damping as BGP and interface dampening know it, with a hold-up as its entry condition. It is a pure function:
// Step(params, state, event, now) returns the next state and a View of it. There is no clock, no goroutine and no I/O in this package; the caller
// supplies now, so every case is a unit test that does not sleep. A State is a plain value: the caller keeps one per interface, path or link.
//
// What the damper guarantees (R-HA-25):
//
//   - Suppression only delays up, never down. A Down event makes View.DampedUp false at once, on every call, whatever the penalty is.
//   - One penalty per physical down transition: a Down while the raw state is already down earns nothing, however often the caller repeats it.
//   - The hold-up: a raw up counts as up for decisions only after it has lasted Params.HoldUp.
//   - The penalty rises by Params.Penalty per down transition and decays with Params.HalfLife; at or above Params.Suppress the path is suppressed
//     (View.Flapping) and stays not-up for decisions until the penalty has decayed to Params.Reuse.
//   - The penalty is clamped at Reuse * 2^(MaxSuppress/HalfLife), so a suppression lasts at most MaxSuppress (default four half-lives).
//   - Raw and damped state are separate fields of View. The raw state is always the truth; only the decision layer (guard, VIP, WAN pivot) reads DampedUp.
//
// The penalty does not survive a dmzd restart: a fresh State is trusted up or down as observed (R-HA-25 rule 9). The rate limiter's counter does
// (see LimiterState).
package damp

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Class names the kind of interface a parameter set is for.
type Class string

// The classes with their own defaults (R-HA-25 rule 5).
const (
	ClassHeartbeat Class = "heartbeat" // one heartbeat path (R-SW-36)
	ClassHALink    Class = "ha_link"   // the dedicated HA link
	ClassOverlay   Class = "overlay"   // the HA overlay
	ClassWAN       Class = "wan"       // a WAN link
)

// Alarm ids (docs/admin/ALERT-CATALOGUE.md). The library names them; the consumer raises them.
const (
	AlarmFlapping = "AL-HA-25" // a path or link is flapping and held not-up for decisions, or every path is untrusted and the node keeps its role (R-HA-25)
	AlarmRoleRate = "AL-HA-30" // the role-change rate limit tripped: failover is no longer initiated (R-HA-30)
)

// Params is one parameter set.
//
// A flap with period T (down once per T) reaches the penalty peak Penalty/(1-f) right after a down, with f = 2^(-T/HalfLife); the value just
// before the next down is Penalty*f/(1-f) (the "steady state" of the owner's analysis). The path is suppressed in the long run exactly when the
// peak reaches Suppress, which for Suppress = 2*Penalty means T <= HalfLife. How soon it is suppressed (the n-th drop) follows from the sum.
type Params struct {
	Penalty     float64       // added per physical down transition (default 1000)
	Suppress    float64       // at or above this the path is suppressed (default 2000)
	Reuse       float64       // a suppressed path is released once the penalty has decayed to this (default 1000)
	HalfLife    time.Duration // the penalty halves in this time
	HoldUp      time.Duration // a raw up must last this long before it counts as up (the entry condition)
	MaxSuppress time.Duration // the longest a suppression can last; 0 means four half-lives
}

// Defaults returns the default parameters of a class. Each is documented with the flap period it is chosen to catch: a path that goes down
// once every T is suppressed, in the long run, when T <= HalfLife (Penalty 1000, Suppress 2000), and a 2 s down / 2 s up flap (T = 4 s) is
// suppressed by the third drop in every class (half-life 10 s or more). An unknown class gets the heartbeat set.
//
//	class      half-life  hold-up  max-suppress  catches (down once every T)
//	heartbeat  10 s       3 s      40 s          T <= 10 s (fast loss of frames)
//	ha_link    15 s       5 s      60 s          T <= 15 s
//	overlay    20 s       5 s      80 s          T <= 20 s
//	wan        30 s       10 s     120 s         T <= 30 s (a 1 s drop every 10 s is suppressed at the third drop)
//
// At T = HalfLife, f = 0.5 and the peak is 2000, the suppress threshold. The heartbeat path and the HA link carry the failover decision and get
// short suppression, so a node is not blind for long; the WAN link tolerates the longest suppression: a WAN that bounces every 10 s is worth
// holding down.
func Defaults(c Class) Params {
	p := Params{Penalty: 1000, Suppress: 2000, Reuse: 1000}
	switch c {
	case ClassHALink:
		p.HalfLife, p.HoldUp = 15*time.Second, 5*time.Second
	case ClassOverlay:
		p.HalfLife, p.HoldUp = 20*time.Second, 5*time.Second
	case ClassWAN:
		p.HalfLife, p.HoldUp = 30*time.Second, 10*time.Second
	default:
		p.HalfLife, p.HoldUp = 10*time.Second, 3*time.Second
	}
	p.MaxSuppress = 4 * p.HalfLife
	return p
}

// Validate reports a parameter set that cannot work.
func (p Params) Validate() error {
	switch {
	case p.Penalty <= 0 || p.Reuse <= 0:
		return errors.New("damp: penalty and reuse must be positive")
	case p.Suppress <= p.Reuse:
		return fmt.Errorf("damp: suppress (%g) must be above reuse (%g)", p.Suppress, p.Reuse)
	case p.HalfLife <= 0:
		return errors.New("damp: half-life must be positive")
	case p.HoldUp < 0 || p.MaxSuppress < 0:
		return errors.New("damp: hold-up and max-suppress must not be negative")
	case p.Ceiling() < p.Suppress:
		return fmt.Errorf("damp: max-suppress %v caps the penalty at %.0f, below suppress %g: the path could never be suppressed", p.maxSuppress(), p.Ceiling(), p.Suppress)
	}
	return nil
}

func (p Params) maxSuppress() time.Duration {
	if p.MaxSuppress == 0 {
		return 4 * p.HalfLife
	}
	return p.MaxSuppress
}

// Ceiling is the penalty clamp: the value that decays to Reuse in exactly MaxSuppress.
func (p Params) Ceiling() float64 {
	return p.Reuse * math.Exp2(float64(p.maxSuppress())/float64(p.HalfLife))
}

// Event is what the caller tells the damper.
type Event int

// The events. Tick carries no news: it moves time forward (hold-up, decay, release).
const (
	Tick Event = iota
	Up         // the raw state is up
	Down       // the raw state is down
)

// State is the damper state of one path. The zero value is not usable; start from New. A State is a value: Step returns the next one.
type State struct {
	RawUp      bool      // the truth, as last told
	DampedUp   bool      // up as the decision layer may trust it
	UpSince    time.Time // when the raw state last went up (the hold-up clock)
	Penalty    float64   // the penalty as of At
	At         time.Time // when Penalty was last decayed to
	Suppressed bool
	Flaps      int // down transitions seen (since New)
}

// New returns the state of a path first seen at now in the raw state rawUp. A path first seen up is trusted at once (a restart clears the
// penalty, R-HA-25 rule 9, and must not wait out a hold-up it has already served).
func New(rawUp bool, now time.Time) State {
	return State{RawUp: rawUp, DampedUp: rawUp, UpSince: now, At: now}
}

// View is the state as reported: raw and damped side by side (R-HA-25 rule 6).
type View struct {
	RawUp         bool
	DampedUp      bool
	Flapping      bool          // suppressed: held not-up for decisions although the raw state may be up
	Penalty       float64       // decayed to now
	Flaps         int           // down transitions seen
	TimeToReuse   time.Duration // while Flapping: how long until the penalty reaches Reuse, if no further down comes; else 0
	HoldUpLeft    time.Duration // while raw up, not suppressed and not yet trusted: how long until DampedUp
	DampedChanged bool          // DampedUp differs from before this call
	FlapStarted   bool          // Flapping began in this call
	FlapEnded     bool          // Flapping ended in this call
}

// NextCheck is how long the caller can wait before a Tick could change anything: the remaining hold-up or the time to reuse, whichever
// applies; 0 means nothing is pending.
func (v View) NextCheck() time.Duration {
	if v.Flapping {
		return v.TimeToReuse
	}
	return v.HoldUpLeft
}

func decay(p Params, pen float64, from, to time.Time) float64 {
	dt := to.Sub(from)
	if dt <= 0 || pen == 0 {
		return pen
	}
	return pen * math.Exp2(-float64(dt)/float64(p.HalfLife))
}

// Step is the whole damper: a pure function of (params, state, event, now). now must not go backwards for one State; if it does, no time passes.
func Step(p Params, s State, ev Event, now time.Time) (State, View) {
	if now.Before(s.At) {
		now = s.At
	}
	wasDamped, wasSuppressed := s.DampedUp, s.Suppressed
	s.Penalty, s.At = decay(p, s.Penalty, s.At, now), now

	switch ev {
	case Down:
		if s.RawUp { // one penalty per physical transition (rule 2)
			s.RawUp = false
			s.Flaps++
			s.Penalty = math.Min(s.Penalty+p.Penalty, p.Ceiling())
		}
		s.DampedUp = false // a down is never delayed (rule 1)
	case Up:
		if !s.RawUp {
			s.RawUp, s.UpSince = true, now
		}
	}
	if !s.RawUp {
		s.DampedUp = false
	}
	if s.Penalty >= p.Suppress {
		s.Suppressed = true
	} else if s.Suppressed && s.Penalty <= p.Reuse*(1+1e-9) {
		s.Suppressed = false
	}
	if s.RawUp && !s.Suppressed && !s.DampedUp && now.Sub(s.UpSince) >= p.HoldUp {
		s.DampedUp = true
	}
	return s, s.view(p, wasDamped, wasSuppressed)
}

func (s State) view(p Params, wasDamped, wasSuppressed bool) View {
	v := View{RawUp: s.RawUp, DampedUp: s.DampedUp, Flapping: s.Suppressed, Penalty: s.Penalty, Flaps: s.Flaps,
		DampedChanged: s.DampedUp != wasDamped, FlapStarted: s.Suppressed && !wasSuppressed, FlapEnded: !s.Suppressed && wasSuppressed}
	if s.Suppressed && s.Penalty > p.Reuse {
		v.TimeToReuse = time.Duration(float64(p.HalfLife) * math.Log2(s.Penalty/p.Reuse))
	}
	if s.RawUp && !s.Suppressed && !s.DampedUp {
		if left := p.HoldUp - s.At.Sub(s.UpSince); left > 0 {
			v.HoldUpLeft = left
		}
	}
	return v
}

// FailSafe is the verdict for a set of paths that together carry one decision (R-HA-25 rule 7).
type FailSafe struct {
	Active bool // no path is trusted up and at least one is untrusted for a reason that may pass: do not promote, keep the current role
	Alarm  bool // at least one path is suppressed: raise AlarmFlapping
}

// AllPathsFailSafe decides the all-paths-suppressed case. When no path is trusted up (DampedUp) and at least one is suppressed or still in its
// hold-up, the lack of a trusted path is not proof that the peer is gone: the node must not promote on it, keeps its current role, and
// alarms when a suppression is the reason. When every path is plainly down (raw down, not suppressed) that is a real loss and the guard's own
// rules apply, so Active is false. When any path is trusted up it is false too. No paths: false.
func AllPathsFailSafe(views []View) FailSafe {
	var fs FailSafe
	untrusted := false
	for _, v := range views {
		if v.DampedUp {
			return FailSafe{}
		}
		if v.Flapping {
			untrusted, fs.Alarm = true, true
		} else if v.RawUp {
			untrusted = true
		}
	}
	fs.Active = untrusted
	return fs
}
