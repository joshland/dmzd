// SPDX-License-Identifier: GPL-2.0-only

// Package lease holds the single-IP WAN lease arithmetic.
// It implements the timing rule of docs/spec/shared-wan-lease.md (R-SW-25), the witness's
// grant table (Witness, R-SW-29) and the node's verdicts on the WAN and on failover (Node,
// the fence and LAN-life rules of 11.14, R-SW-29). The signed datagrams are internal/witness; the standby's own
// grant (11.14, the spec's renewal and grant datagrams between the nodes) is not built.
package lease

import "time"

// Default timing constants (Q-LEASE-3 starting values): lease L, renewal R, guard G.
const (
	DefaultL = 1 * time.Second
	DefaultR = 200 * time.Millisecond
	DefaultG = 500 * time.Millisecond
)

// Holder tracks a lease on the holder's own monotonic clock. Times are offsets
// from any fixed origin of that clock (time.Duration since boot, or time.Since of a
// start instant); no wall clock and no peer time is compared (R-SW-25).
type Holder struct {
	L       time.Duration
	granted bool
	until   time.Duration
}

// Granted records a grant for a request the holder sent at tSend. The lease ends at
// tSend+L (R-SW-25), never at the time the grant arrived. A grant for an older request
// than the one already held never shortens or lengthens the lease beyond the latest send.
func (h *Holder) Granted(tSend time.Duration) {
	end := tSend + h.L
	if !h.granted || end > h.until {
		h.until = end
		h.granted = true
	}
}

// Valid reports whether the holder may still use the WAN at now (R-SW-25).
func (h *Holder) Valid(now time.Duration) bool { return h.granted && now < h.until }

// Remaining is the time left on the lease at now, 0 when none.
func (h *Holder) Remaining(now time.Duration) time.Duration {
	if !h.Valid(now) {
		return 0
	}
	return h.until - now
}

// Grantor tracks the promise a grantor gave, on its own monotonic clock (R-SW-25).
type Grantor struct {
	L, G    time.Duration
	granted bool
	until   time.Duration
}

// Grant records a grant made at tGrant; the promise ends at tGrant+L+G (R-SW-25).
func (g *Grantor) Grant(tGrant time.Duration) {
	end := tGrant + g.L + g.G
	if !g.granted || end > g.until {
		g.until = end
		g.granted = true
	}
}

// PromiseRunning reports whether a promise given is still running at now.
func (g *Grantor) PromiseRunning(now time.Duration) bool { return g.granted && now < g.until }

// Clear ends the promise at once (a holder that released its lease has stopped using the WAN, R-SW-29).
func (g *Grantor) Clear() { g.granted = false; g.until = 0 }

// PromiseEnds is the monotonic time at which the promise ends; ok is false when none was given.
func (g *Grantor) PromiseEnds() (t time.Duration, ok bool) { return g.until, g.granted }
