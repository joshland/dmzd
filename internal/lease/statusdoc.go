// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"fmt"
	"time"
)

// Failover is the "failover: allowed | blocked (<reason>)" answer of the status (contract ha-lease 9.4).
type Failover struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// StatusDoc is the `witness` object of the guard's status JSON (contract 9.4) and what `dmzctl ha status` and the login message print from. The existing `lease` key of the
// status is the dhcp lease; this is its own object.
type StatusDoc struct {
	State       string   `json:"state"`
	Mode        string   `json:"mode,omitempty"`
	Cause       string   `json:"cause,omitempty"`
	SinceS      float64  `json:"since_s,omitempty"`
	StartLeftMS int64    `json:"start_left_ms,omitempty"`
	Holder      string   `json:"holder"`
	Epoch       uint64   `json:"epoch"`
	RemainingMS int64    `json:"remaining_ms"`
	Renewals    uint64   `json:"renewals"`
	Failures    uint64   `json:"failures"`
	Fence       uint64   `json:"fence"`
	StateLost   bool     `json:"state_lost,omitempty"`
	Failover    Failover `json:"failover"`
}

// StatusDoc snapshots the node's lease and view at now; in carries what the guard knows (the peer heard).
func (n *Node) StatusDoc(now time.Duration, in Inputs) StatusDoc {
	vi := n.View(now)
	ok, why := n.FailoverVerdict(now, in)
	d := StatusDoc{State: vi.State, Mode: n.v.lastMode, Cause: vi.Cause, Holder: n.curHolder, Epoch: n.curEpoch, RemainingMS: n.hold.Remaining(now).Milliseconds(),
		Renewals: n.renewals, Failures: n.failures, Fence: n.fences, StateLost: vi.StateLost, Failover: Failover{Allowed: ok, Reason: why}}
	if vi.State == ViewFaulted || vi.State == ViewUnreachable {
		d.SinceS = (now - vi.Since).Seconds()
	}
	d.StartLeftMS = vi.StartLeft.Milliseconds()
	return d
}

// Lines are the three status lines of the contract 9.4 (witness, lease, failover) as `dmzctl ha status` and the login message print them.
func (d StatusDoc) Lines() []string {
	w := d.State
	switch d.State {
	case ViewStarting:
		w = fmt.Sprintf("starting (%d s left)", (d.StartLeftMS+999)/1000)
	case ViewUnreachable:
		w = fmt.Sprintf("unreachable (since %d s)", int(d.SinceS))
	case ViewFaulted:
		w = fmt.Sprintf("faulted (%s)", d.Cause)
	}
	l := "none"
	if d.Holder != "" {
		l = fmt.Sprintf("holder %s, epoch %d", d.Holder, d.Epoch)
		if d.RemainingMS > 0 {
			l += fmt.Sprintf(", %d ms left", d.RemainingMS)
		}
	}
	f := "allowed"
	if !d.Failover.Allowed {
		f = "blocked (" + d.Failover.Reason + ")"
	}
	return []string{"witness:  " + w, "lease:    " + l, "failover: " + f}
}
