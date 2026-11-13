// SPDX-License-Identifier: GPL-2.0-only

package damp

import "time"

// Override is the keys of one `ha.damping.<class>` mapping a document sets (nil: not set). The config validator and the model both build it, so that a
// set that cannot work is refused where the document is checked and the guard reads exactly what was checked (R-HA-25 rule 5).
type Override struct {
	Penalty, Suppress, Reuse      *float64
	HalfLife, HoldUp, MaxSuppress *time.Duration
}

// With lays the keys of o over p. A half-life that is set without a max-suppress takes the default max-suppress of four half-lives: the default
// follows the half-life it was written for.
func (p Params) With(o Override) Params {
	if o.Penalty != nil {
		p.Penalty = *o.Penalty
	}
	if o.Suppress != nil {
		p.Suppress = *o.Suppress
	}
	if o.Reuse != nil {
		p.Reuse = *o.Reuse
	}
	if o.HalfLife != nil {
		p.HalfLife = *o.HalfLife
		if o.MaxSuppress == nil {
			p.MaxSuppress = 4 * p.HalfLife
		}
	}
	if o.HoldUp != nil {
		p.HoldUp = *o.HoldUp
	}
	if o.MaxSuppress != nil {
		p.MaxSuppress = *o.MaxSuppress
	}
	return p
}

// LimiterOverride is the keys of `ha.damping.role_limit` a document sets.
type LimiterOverride struct {
	N                *int
	Window, Cooldown *time.Duration
}

// With lays the keys of o over p.
func (p LimiterParams) With(o LimiterOverride) LimiterParams {
	if o.N != nil {
		p.N = *o.N
	}
	if o.Window != nil {
		p.Window = *o.Window
	}
	if o.Cooldown != nil {
		p.Cooldown = *o.Cooldown
	}
	return p
}
