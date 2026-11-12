// SPDX-License-Identifier: GPL-2.0-only

package damp

import (
	"encoding/json"
	"fmt"
	"time"
)

// LimiterParams is the role-change rate limit (R-HA-30): after N role changes within Window the node stops initiating failover until Cooldown has
// passed or the operator resets it.
type LimiterParams struct {
	N        int           // role changes in Window that trip the limit
	Window   time.Duration // the sliding window (M minutes)
	Cooldown time.Duration // how long a trip lasts without an operator reset
}

// DefaultLimiter is 4 role changes in 10 minutes, a 30 minute cool-down: one honest failover and one honest failback fit with room to spare;
// a crash loop or a flapping health check that moves the role every minute trips it on the fourth change.
func DefaultLimiter() LimiterParams {
	return LimiterParams{N: 4, Window: 10 * time.Minute, Cooldown: 30 * time.Minute}
}

// Validate reports parameters that cannot work.
func (p LimiterParams) Validate() error {
	if p.N < 1 || p.Window <= 0 || p.Cooldown <= 0 {
		return fmt.Errorf("damp: limiter needs N >= 1, a window and a cool-down (got %d, %v, %v)", p.N, p.Window, p.Cooldown)
	}
	return nil
}

// LimiterState is the counter. It is a plain value and survives a restart: Marshal it after every change and UnmarshalLimiter it at start (R-HA-30).
type LimiterState struct {
	Changes   []time.Time `json:"changes"`              // role changes inside the window, oldest first
	TrippedAt time.Time   `json:"tripped_at,omitempty"` // zero when not tripped
}

// Tripped reports whether the limit is in force in s (before expiry at some later time; use Check for that).
func (s LimiterState) Tripped() bool { return !s.TrippedAt.IsZero() }

// LimiterVerdict is what Check says.
type LimiterVerdict struct {
	Allowed bool      // may this node initiate a role change now
	Tripped bool      // the limit is in force
	Until   time.Time // while Tripped: when the cool-down ends (an operator reset ends it earlier)
}

// prune drops changes outside the window and clamps any in the future (the wall clock went back) to now, and expires a finished trip.
func prune(p LimiterParams, s LimiterState, now time.Time) LimiterState {
	var keep []time.Time
	for _, t := range s.Changes {
		if t.After(now) {
			t = now
		}
		if now.Sub(t) < p.Window {
			keep = append(keep, t)
		}
	}
	s.Changes = keep
	if s.Tripped() && now.Sub(s.TrippedAt) >= p.Cooldown {
		s = LimiterState{}
	}
	return s
}

// Check returns the state brought up to now (old changes dropped, a finished cool-down cleared) and whether a role change may be initiated.
func Check(p LimiterParams, s LimiterState, now time.Time) (LimiterState, LimiterVerdict) {
	s = prune(p, s, now)
	if s.Tripped() {
		return s, LimiterVerdict{Tripped: true, Until: s.TrippedAt.Add(p.Cooldown)}
	}
	return s, LimiterVerdict{Allowed: true}
}

// Record counts a role change that happened at now (initiated here or seen). It returns the new state and whether this change tripped the
// limit, which is when the caller raises AlarmRoleRate and stops initiating failover. A change recorded while already tripped does not extend
// the cool-down.
func Record(p LimiterParams, s LimiterState, now time.Time) (LimiterState, bool) {
	s = prune(p, s, now)
	s.Changes = append(s.Changes, now)
	if !s.Tripped() && len(s.Changes) >= p.N {
		s.TrippedAt = now
		return s, true
	}
	return s, false
}

// Reset is the operator's reset: the counter and the trip are cleared.
func Reset() LimiterState { return LimiterState{} }

// Marshal encodes the counter for the state file.
func (s LimiterState) Marshal() ([]byte, error) { return json.Marshal(s) }

// UnmarshalLimiter decodes a counter written by Marshal. The caller treats an unreadable file as a fresh counter and says so in the journal.
func UnmarshalLimiter(b []byte) (LimiterState, error) {
	var s LimiterState
	if err := json.Unmarshal(b, &s); err != nil {
		return LimiterState{}, fmt.Errorf("damp: limiter state: %w", err)
	}
	return s, nil
}
