// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import "time"

// The empty-Kea guard (R-DNSN-4, LEASED-SPEC 6): a read that yields no leases while the ledger holds dynamic records is held until a second empty
// read, at least the confirm time after the first, confirms it. Any non-empty read ends the episode. Errors never reach decide.
type guardAction int

const (
	guardApply guardAction = iota
	guardHoldFirst
	guardHoldAgain
	guardApplyConfirmed
)

type emptyGuard struct {
	first time.Time // first empty read of the open episode; zero when none
}

func (g *emptyGuard) decide(liveCount, ledgerCount int, now time.Time, confirm time.Duration) guardAction {
	if liveCount != 0 || ledgerCount == 0 || confirm <= 0 {
		g.first = time.Time{}
		return guardApply
	}
	if g.first.IsZero() {
		g.first = now
		return guardHoldFirst
	}
	if now.Sub(g.first) >= confirm {
		g.first = time.Time{}
		return guardApplyConfirmed
	}
	return guardHoldAgain
}
