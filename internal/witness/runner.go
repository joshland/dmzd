// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"context"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// Requester is the witness client as the Runner needs it (Client implements it; tests fake it).
type Requester interface {
	Request(op string, epoch uint64) (Reply, error)
}

// Runner drives a node's lease.Node against the witness (R-SW-29): an active node renews every R, a standby probes every second and acquires only when it
// wants to take over. It owns no decision: it feeds the answers (and the losses) to the Node, whose verdicts the guard reads.
type Runner struct {
	Node *lease.Node
	Req  Requester
	// Now is the client's monotonic offset (time since Client.Origin): the same clock as Reply.TSend and TRecv.
	Now func() time.Duration
}

// NewRunner ties a client and a node together on the client's own clock.
func NewRunner(c *Client, n *lease.Node) *Runner {
	return &Runner{Node: n, Req: c, Now: func() time.Duration { return time.Since(c.Origin) }}
}

// Step sends one request and applies its answer. active is this node's role; takeover is set by a standby whose peer has been silent long enough and that
// wants the lease (the guard decides). It returns the op it sent and whether the witness answered.
func (r *Runner) Step(active, takeover bool) (op string, answered bool) {
	var epoch uint64
	switch {
	case active:
		op, epoch = r.Node.Op()
	case takeover:
		op = lease.OpAcquire
	default:
		op = lease.OpProbe
	}
	rep, err := r.Req.Request(op, epoch)
	if err != nil {
		r.Node.OnLoss()
		r.Node.Tick(r.Now())
		return op, false
	}
	r.Node.OnReply(rep.TSend, rep.TRecv, lease.ReplyInfo{Kind: rep.Kind, Holder: rep.Holder, Reason: rep.Reason, Epoch: rep.Epoch, Mode: rep.Mode, Cause: rep.Cause,
		StateLost: rep.StateLost, StartLeft: rep.StartLeft, Boot: rep.Boot})
	r.Node.Tick(r.Now())
	return op, true
}

// Run steps until ctx ends: every R while role says active, every second otherwise. role is read at each step.
func (r *Runner) Run(ctx context.Context, role func() (active, takeover bool)) {
	for {
		active, takeover := role()
		r.Step(active, takeover)
		d := time.Second
		if active || takeover {
			d = lease.DefaultR
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
	}
}
