// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"fmt"
	"time"
)

// The node's view of the witness (contract ha-lease 9.1): absent, operational, starting, unreachable, faulted. It is the single code path of the guard's lease logic: an
// answer and a notice carry the same mode and cause, and a faulted view reverts the node to today's failover.
const (
	ViewAbsent      = "absent"
	ViewOperational = "operational"
	ViewStarting    = "starting"
	ViewUnreachable = "unreachable"
	ViewFaulted     = "faulted"
)

// Causes the node itself adds (the witness's own are in witness.go).
const (
	CauseRestarting         = "crash-loop"
	CauseFlapping           = "flapping"
	CauseEpochWentBack      = "epoch went back"
	CauseUnreachableTimeout = "unreachable-timeout"
)

// On unreachable (ha.witness_lease.on_unreachable): block failover for as long as the witness is silent (the default) or revert to today's failover after RevertAfter.
const (
	OnUnreachableBlock  = "block"
	OnUnreachableRevert = "revert"
)

// Windows of the faulted judgement made by the node (contract 9.1).
const (
	crashLoopBoots   = 3
	crashLoopWindow  = 10 * time.Minute
	flapTransitions  = 6
	flapWindow       = 2 * time.Minute
	modeChanges      = 3
	modeChangeWindow = 10 * time.Minute
	faultHoldDown    = 5 * time.Minute // crash-loop and flapping end after this long without a new sign
	goodAnswers      = 3               // a reported fault ends after this many established answers...
	goodGap          = 3 * time.Second // ...at least this far apart
	DefaultRevert    = 10 * time.Minute
)

// NodeConfig is what ha.witness_lease sets for the node's view: the one setting about a witness that never answers.
type NodeConfig struct {
	OnUnreachable string        // block (default) or revert
	RevertAfter   time.Duration // with revert; DefaultRevert when 0
}

// ReplyInfo is an answer (or a notice) of the witness as the node's view reads it.
type ReplyInfo struct {
	Kind, Holder, Reason string
	Epoch                uint64
	Mode, Cause          string
	StateLost            bool
	StartLeft            time.Duration
	Boot                 uint64
}

type faultState struct {
	on     bool
	cause  string
	kind   string // reported, notice, crash, flap, regress, timeout
	since  time.Duration
	last   time.Duration // the last sign of the cause (crash-loop and flapping)
	goods  int
	goodAt time.Duration
}

// view state kept on the Node (see node.go for the lease fields).
type viewState struct {
	configured  bool
	cfg         NodeConfig
	lastMode    string
	lastCause   string
	lastBoot    uint64
	haveBoot    bool
	startLeft   time.Duration
	stateLost   bool
	boots       []time.Duration
	flips       []time.Duration
	modeChanges []time.Duration
	silent      bool
	silentSince time.Duration
	fault       faultState
	floor       uint64
}

// Configure turns the witness on for this node (the pair has ha.witness_lease): without it the view is absent and nothing here changes today's behaviour.
func (n *Node) Configure(c NodeConfig) {
	if c.OnUnreachable == "" {
		c.OnUnreachable = OnUnreachableBlock
	}
	if c.OnUnreachable == OnUnreachableRevert && c.RevertAfter <= 0 {
		c.RevertAfter = DefaultRevert
	}
	n.v.configured, n.v.cfg = true, c
}

// SetFloor sets the node's epoch floor (the highest epoch it has seen, from the floor file); Floor returns it, for the caller to persist when it rose.
func (n *Node) SetFloor(f uint64) { n.v.floor = f }
func (n *Node) Floor() uint64     { return n.v.floor }

func prune(ts []time.Duration, now, window time.Duration) []time.Duration {
	out := ts[:0]
	for _, t := range ts {
		if now-t < window {
			out = append(out, t)
		}
	}
	return out
}

func (n *Node) setFault(now time.Duration, cause, kind string) {
	f := &n.v.fault
	if f.on && f.kind == kind && f.cause == cause {
		f.last = now
		return
	}
	*f = faultState{on: true, cause: cause, kind: kind, since: now, last: now}
}

// OnReply applies one answer of the witness (the ones the Runner gets): the lease part as before, then the view: the witness's mode and cause, its boot (a restart),
// the epoch floor, and the signs of a crash loop or of flapping. A refusal from a witness that is not established (starting, faulted, stopping) says nothing about this node's
// lease: it is not a fence.
func (n *Node) OnReply(tSend, now time.Duration, r ReplyInfo) {
	v := &n.v
	if !v.configured {
		n.OnAnswer(tSend, now, r.Kind, r.Holder, r.Epoch, r.Reason)
		return
	}
	// silence ends
	if v.silent {
		v.silent = false
		v.flips = append(prune(v.flips, now, flapWindow), now)
	}
	// a new boot: the witness restarted (a hello does the same)
	if v.haveBoot && r.Boot != 0 && r.Boot != v.lastBoot {
		v.boots = append(prune(v.boots, now, crashLoopWindow), now)
		if v.fault.on && (v.fault.kind == "notice" || v.fault.kind == "regress" || v.fault.kind == "timeout") {
			v.fault = faultState{} // it has come back: the announced stop, the old epoch and the silence are over
		}
		if len(v.boots) >= crashLoopBoots {
			n.setFault(now, CauseRestarting, "crash")
		}
	}
	if r.Boot != 0 {
		v.lastBoot, v.haveBoot = r.Boot, true
	}
	// mode changes
	if v.lastMode != "" && r.Mode != "" && r.Mode != v.lastMode {
		v.modeChanges = append(prune(v.modeChanges, now, modeChangeWindow), now)
		if len(v.modeChanges) >= modeChanges {
			n.setFault(now, CauseFlapping, "flap")
		}
	}
	if r.Mode != "" {
		v.lastMode, v.lastCause = r.Mode, r.Cause
	}
	v.startLeft, v.stateLost = r.StartLeft, r.StateLost
	// the lease part
	switch {
	case r.Kind == KindRefuse && r.Mode != ModeEstablished && r.Mode != "":
		n.seen, n.lastReply = true, now // reachable, and not an answer about this node's lease
		n.curHolder, n.curEpoch = r.Holder, r.Epoch
	default:
		n.OnAnswer(tSend, now, r.Kind, r.Holder, r.Epoch, r.Reason)
	}
	// the epoch floor: an established witness that answers below it has lost its state and not recovered
	if EpochRegressed(v.floor, r.Epoch, r.Mode) {
		n.setFault(now, CauseEpochWentBack, "regress")
	} else if r.Epoch > v.floor && r.Mode != ModeFaulted {
		v.floor = r.Epoch
	}
	// a reported fault: the witness says so (a stopping witness is leaving: the same path as its notice)
	switch r.Mode {
	case ModeFaulted:
		n.setFault(now, r.Cause, "reported")
		v.fault.goods = 0
	case ModeStopping:
		n.setFault(now, CauseShutdown, "notice")
	case ModeEstablished:
		if v.fault.on && v.fault.kind == "reported" {
			if v.fault.goods == 0 || now-v.fault.goodAt >= goodGap {
				v.fault.goods++
				v.fault.goodAt = now
			}
			if v.fault.goods >= goodAnswers {
				v.fault = faultState{}
			}
		}
		if v.fault.on && v.fault.kind == "timeout" {
			v.fault = faultState{} // silence was the cause; the first answer ends it
		}
	}
}

// OnNotice applies a verified notice of the witness (witness.CheckNotice has checked it): the witness is faulted with its cause, at once (contract 9.13).
func (n *Node) OnNotice(now time.Duration, cause string) {
	if !n.v.configured {
		return
	}
	n.setFault(now, cause, "notice")
}

// OnHello applies a verified hello of a new witness incarnation: the announced stop is over; the view becomes starting (the mode the hello carries) until it is established.
func (n *Node) OnHello(now time.Duration, boot uint64, startLeft time.Duration) {
	v := &n.v
	if !v.configured {
		return
	}
	if v.fault.on && (v.fault.kind == "notice" || v.fault.kind == "timeout" || v.fault.kind == "regress") {
		v.fault = faultState{}
	}
	v.lastMode, v.lastBoot, v.haveBoot, v.startLeft = ModeStartup, boot, true, startLeft
	n.seen, n.lastReply = true, now
	if v.silent {
		v.silent = false
	}
}

// Tick is called every guard tick: it notices silence (and counts a flap), applies on_unreachable: revert, and ends the crash-loop and flapping faults when their hold-down has passed.
func (n *Node) Tick(now time.Duration) {
	v := &n.v
	if !v.configured {
		return
	}
	if (!n.seen || now-n.lastReply >= n.Reach) && !v.silent {
		v.silent, v.silentSince = true, now
		if n.seen {
			v.flips = append(prune(v.flips, now, flapWindow), now)
			if len(prune(v.flips, now, flapWindow)) >= flapTransitions {
				n.setFault(now, CauseFlapping, "flap")
			}
		}
	}
	if v.silent && v.cfg.OnUnreachable == OnUnreachableRevert && !v.fault.on && now-n.lastReplyOrStart() >= v.cfg.RevertAfter {
		n.setFault(now, CauseUnreachableTimeout, "timeout")
	}
	if v.fault.on && (v.fault.kind == "crash" || v.fault.kind == "flap") && now-v.fault.last >= faultHoldDown {
		if v.fault.kind == "crash" && len(prune(v.boots, now, crashLoopWindow)) >= crashLoopBoots {
			return
		}
		v.fault = faultState{}
	}
}

// lastReplyOrStart is when silence began counting for the revert: the last answer, or the first Tick when there never was one.
func (n *Node) lastReplyOrStart() time.Duration {
	if n.seen {
		return n.lastReply
	}
	return n.v.silentSince
}

// ViewInfo is the node's view of the witness at now.
type ViewInfo struct {
	State     string
	Cause     string        // faulted: why
	Since     time.Duration // faulted or unreachable: since when
	StartLeft time.Duration // starting: what is left of the witness's startup
	StateLost bool          // the witness adopted an epoch above its own (the planned alert for a lost state)
}

// View is the node's view of the witness at now.
func (n *Node) View(now time.Duration) ViewInfo {
	v := &n.v
	switch {
	case !v.configured:
		return ViewInfo{State: ViewAbsent}
	case v.fault.on:
		return ViewInfo{State: ViewFaulted, Cause: v.fault.cause, Since: v.fault.since, StateLost: v.stateLost}
	case !n.seen || now-n.lastReply >= n.Reach:
		since := v.silentSince
		if n.seen && !v.silent {
			since = n.lastReply
		}
		return ViewInfo{State: ViewUnreachable, Since: since, StateLost: v.stateLost}
	case v.lastMode == ModeStartup:
		return ViewInfo{State: ViewStarting, StartLeft: v.startLeft, StateLost: v.stateLost}
	}
	return ViewInfo{State: ViewOperational, StateLost: v.stateLost}
}

// FailoverVerdict answers "would the standby become active by itself now if the active node died?" (contract 9.4): allowed, or blocked with a reason from the closed list.
// Without a witness, and with a faulted one, the guard's own rules of 11.4 decide (allowed here: their reasons are the guard's); a witness that is starting or
// unreachable blocks; an operational one allows it, unless the peer is heard.
func (n *Node) FailoverVerdict(now time.Duration, in Inputs) (allowed bool, reason string) {
	vi := n.View(now)
	switch vi.State {
	case ViewStarting:
		return false, fmt.Sprintf("witness starting (%d s left)", int((vi.StartLeft+time.Second-1)/time.Second))
	case ViewUnreachable:
		return false, "witness unreachable"
	case ViewOperational:
		if in.PeerHeard {
			return false, "peer is heard"
		}
		if n.refused {
			return false, "witness has not granted this node the lease"
		}
	}
	return true, ""
}
