// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"fmt"
	"time"
)

// DefaultReach is how long after its last answer a witness counts as reachable: three probe intervals of a standby (the path timeout of R-SW-36).
const DefaultReach = 3 * time.Second

// Inputs are what the guard knows besides the witness (11.14 LAN life, R-SW-29): whether the peer is heard on a native path (the interim stand-in for the
// standby's grant, Q-LEASE-8 option B), whether the LAN shows life, and how long both heartbeat paths have been silent.
type Inputs struct {
	PeerHeard  bool
	LANLife    bool
	PeerSilent time.Duration
}

// Verdict is the answer of Node.Evaluate for an active node.
type Verdict struct {
	UseWAN bool
	Reason string
	Fence  bool // the node just went from using the WAN to not using it: run the BACKUP pivot (11.14, the fence)
}

// Node is one node's view of the witness lease (11.14 fence, R-SW-29). Pure: the caller passes its own monotonic offsets, the time a request was sent (R-SW-25)
// and the time an answer arrived.
type Node struct {
	Self  string
	L, G  time.Duration
	Reach time.Duration

	v         viewState // the view of the witness (view.go); not configured: the legacy behaviour of the first design
	hold      Holder
	epoch     uint64 // the epoch granted to this node, 0 none
	seen      bool   // any answer at all
	lastReply time.Duration
	refused   bool
	refuseWhy string
	curHolder string
	curEpoch  uint64
	using     bool
	fences    uint64
	renewals  uint64
	failures  uint64
}

// NewNode makes a node with the starting constants where l or g is 0.
func NewNode(self string, l, g time.Duration) *Node {
	if l <= 0 {
		l = DefaultL
	}
	if g <= 0 {
		g = DefaultG
	}
	return &Node{Self: self, L: l, G: g, Reach: DefaultReach, hold: Holder{L: l}}
}

// OnAnswer records an answer to a request that was sent at tSend and answered at now. kind, holder, epoch and reason are the witness's fields.
// A grant to this node renews the lease to tSend+L (R-SW-25). A refusal ends it: the witness is up and says another node holds it, or that this
// node's epoch is stale (11.14 fence). An info answer only proves reachability.
func (n *Node) OnAnswer(tSend, now time.Duration, kind, holder string, epoch uint64, reason string) {
	n.seen, n.lastReply = true, now
	n.curHolder, n.curEpoch = holder, epoch
	switch kind {
	case KindGrant:
		if holder != n.Self {
			return // a release acknowledgement names no holder (or another one)
		}
		n.hold.Granted(tSend)
		n.epoch, n.refused, n.refuseWhy = epoch, false, ""
		n.renewals++
	case KindRefuse:
		n.refused, n.refuseWhy = true, reason
		n.hold = Holder{L: n.L}
		n.epoch = 0
		n.failures++
	}
}

// Release is the node's side of a release the witness acknowledged: it holds no lease and no epoch any more (it stopped using the WAN first).
func (n *Node) Release() {
	n.hold = Holder{L: n.L}
	n.epoch = 0
	n.refused, n.refuseWhy = false, ""
}

// OnLoss counts a request that got no answer within its interval.
func (n *Node) OnLoss() { n.failures++ }

// Reachable reports whether the witness answered within Reach of now.
func (n *Node) Reachable(now time.Duration) bool { return n.seen && now-n.lastReply < n.Reach }

// Epoch is the epoch this node holds (0 none); Fences the number of fences so far.
func (n *Node) Epoch() uint64  { return n.epoch }
func (n *Node) Fences() uint64 { return n.fences }

// Op is the request an active node sends next: renew while it holds an epoch, acquire otherwise.
func (n *Node) Op() (op string, epoch uint64) {
	if n.epoch != 0 && !n.refused {
		return OpRenew, n.epoch
	}
	return OpAcquire, 0
}

// Evaluate decides whether an active node may use the WAN at now (11.14 fence and LAN life, R-SW-29, Q-LEASE-6):
//
//  1. the witness refused the node: no (fence now; the witness is up and another node holds the lease or the epoch is stale);
//  2. a valid witness lease: yes;
//  3. the lease lapsed with no refusal (the witness is silent): yes while the peer is heard or the LAN shows life, because a witness failure never takes
//     the WAN down; no only when none of them holds.
func (n *Node) Evaluate(now time.Duration, in Inputs) Verdict {
	v := n.decide(now, in)
	if n.using && !v.UseWAN {
		v.Fence = true
		n.fences++
	}
	n.using = v.UseWAN
	return v
}

func (n *Node) decide(now time.Duration, in Inputs) Verdict {
	if n.v.configured {
		// contract 9.1: a faulted witness reverts the node to today's failover (no lease rule, no fence); with the witness operational, starting or unreachable the lease rules
		// hold and the LAN-life fallback of the no-witness design is not used (owner: "if we lose the witness and the peer, we assume we're dead and fence")
		if vi := n.View(now); vi.State == ViewFaulted {
			return Verdict{UseWAN: true, Reason: "witness faulted (" + vi.Cause + "): today's failover, no lease fence"}
		}
		switch {
		case n.refused:
			return Verdict{Reason: "the witness refused this node: " + n.refuseWhy}
		case n.hold.Valid(now):
			return Verdict{UseWAN: true, Reason: "witness lease valid"}
		case in.PeerHeard:
			return Verdict{UseWAN: true, Reason: "witness lease lapsed, peer alive (standby grant stand-in, Q-LEASE-8)"}
		}
		return Verdict{Reason: "no witness lease, witness and peer silent: assumed cut off, fenced"}
	}
	switch {
	case n.refused:
		return Verdict{Reason: "the witness refused this node: " + n.refuseWhy}
	case n.hold.Valid(now):
		return Verdict{UseWAN: true, Reason: "witness lease valid"}
	case in.PeerHeard:
		return Verdict{UseWAN: true, Reason: "witness lease lapsed, peer alive (standby grant stand-in, Q-LEASE-8)"}
	case in.LANLife:
		return Verdict{UseWAN: true, Reason: "witness lease lapsed, LAN shows life (11.14 LAN life)"}
	}
	return Verdict{Reason: "no witness lease, peer silent, LAN shows no life"}
}

// Failover says whether the standby could take over by itself now (R-SW-29 (b)): only while the witness is reachable. The reason is for the status line.
func (n *Node) Failover(now time.Duration) (possible bool, reason string) {
	if !n.Reachable(now) {
		return false, "witness unreachable"
	}
	return true, ""
}

// MayBecomeActive says whether a standby may pivot to active now (11.14 promise rule, R-SW-29 (b)): it holds a witness grant (acquired after the witness's promise
// to the old holder ended) and both heartbeat paths have been silent for more than L+G.
func (n *Node) MayBecomeActive(now time.Duration, in Inputs) (bool, string) {
	if n.v.configured {
		switch vi := n.View(now); vi.State {
		case ViewFaulted:
			return true, "witness faulted (" + vi.Cause + "): today's rules decide"
		case ViewStarting, ViewUnreachable:
			_, why := n.FailoverVerdict(now, in)
			return false, "automatic failover is blocked: " + why
		}
	}
	switch {
	case !n.Reachable(now):
		return false, "automatic failover is impossible: witness unreachable"
	case in.PeerHeard || in.PeerSilent <= n.L+n.G:
		return false, fmt.Sprintf("peer heard or silent for less than %v", n.L+n.G)
	case n.refused || !n.hold.Valid(now):
		return false, "no witness grant yet"
	}
	return true, fmt.Sprintf("witness granted epoch %d", n.epoch)
}

// StatusLine is the lease part of the status (11.14).
type StatusLine struct {
	Holder      string `json:"holder"`
	Epoch       uint64 `json:"epoch"`
	RemainingMS int64  `json:"remaining_ms"`
	Renewals    uint64 `json:"renewals"`
	Failures    uint64 `json:"failures"`
	Fence       uint64 `json:"fence"`
	Reachable   bool   `json:"witness_reachable"`
	Failover    string `json:"failover"`
}

// Status snapshots the node's lease at now.
func (n *Node) Status(now time.Duration) StatusLine {
	fo := "possible"
	if ok, why := n.Failover(now); !ok {
		fo = "impossible (" + why + ")"
	}
	return StatusLine{Holder: n.curHolder, Epoch: n.curEpoch, RemainingMS: n.hold.Remaining(now).Milliseconds(),
		Renewals: n.renewals, Failures: n.failures, Fence: n.fences, Reachable: n.Reachable(now), Failover: fo}
}
