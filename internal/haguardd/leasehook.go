// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
)

// BootGrace is how long after the guard starts a holder is not fenced for lack of a lease: after a total power loss the witness and the peer may still be booting, and a lone
// primary must not stay dark for a witness that is only young (an addition to the contract's rule, for the owner's review: WITNESS-PLAN section 9).
const BootGrace = 60 * time.Second

// LeaseHook is the guard's side of the witness (contract ha-lease 9): it runs the request loop against the witness, listens for its notice and hello, and tells the machine every tick
// what the lease says (ha.LeaseView). It exists only in a pair with ha.witness_lease; without it the guard behaves as before.
type LeaseHook struct {
	mu     sync.Mutex
	node   *lease.Node
	client *witness.Client
	keys   [][]byte
	pair   string
	logf   func(string)

	active     bool // this node is MASTER
	takeover   bool // a standby that wants the lease now
	doRelease  bool // the holder gives the lease up (it is yielding or fenced)
	wanUp      bool // the shared WAN device exists (the last observation)
	released   bool // the release for this stint has been sent
	leaving    bool // the holder is yielding, fenced or stopping: it must not ask for the lease again while keepalived still has it MASTER
	deadSince  time.Duration
	deadKnown  bool
	last       witness.Last
	lastView   string
	lastRefuse string
	stopping   bool // the guard is stopping: a holder is fenced first (contract 9.5)
	// Grace is the boot grace (BootGrace unless a test sets it); Clock replaces the monotonic clock in tests.
	Grace time.Duration
	Clock func() time.Duration
	// Bye tells the peer this guard is stopping (the guard's SendBye); nil in tests.
	Bye func() bool
}

// NewLeaseHook builds the hook for this node: name is the node name the witness knows it by ("primary" or "secondary").
func NewLeaseHook(wl *model.WitnessLease, pair, name string, key []byte, logf func(string)) *LeaseHook {
	addr := net.JoinHostPort(wl.Addr.String(), strconv.Itoa(int(wl.Port)))
	c := witness.NewClient(addr, key, name, pair)
	n := lease.NewNode(name, 0, 0)
	n.Configure(lease.NodeConfig{OnUnreachable: wl.OnUnreachable, RevertAfter: wl.RevertAfter})
	return &LeaseHook{node: n, client: c, keys: [][]byte{key}, pair: pair, logf: logf, Grace: BootGrace}
}

func (h *LeaseHook) now() time.Duration {
	if h.Clock != nil {
		return h.Clock()
	}
	return time.Since(h.client.Origin)
}

// Probe is ha.Guard.LeaseProbe: it reads this tick's observation, asks the pure logic of lease.Node and returns the machine's inputs (contract 9.2, 9.3).
func (h *LeaseHook) Probe(o ha.Obs, phase string) *ha.LeaseView {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.node.Tick(now)
	peerHeard := o.GuardHeard() // R-HA-43: a ping alone is not the guard
	switch {
	case peerHeard:
		h.deadKnown = false
	case !h.deadKnown:
		h.deadSince, h.deadKnown = now, true
	}
	var silent time.Duration
	if h.deadKnown {
		silent = now - h.deadSince
	}
	// a peer that is yielding or fenced has stopped using the WAN: for the lease it is gone (a planned handover or takeback needs no wait, contract 9.3 row 3 of 9.2)
	// A peer that has stopped using the WAN is gone for the lease: it is yielding or fenced, it reports a VRRP state other than MASTER (a handover, maintenance, a cold start where
	// nobody is MASTER yet), or its guard announced its stop (the death knell). Whoever is not MASTER then asks the witness, which grants one node.
	yielding := o.VRRP != "MASTER" && (o.PeerBye || o.Peer != nil && (o.Peer.Phase == ha.PhaseYield || o.Peer.Phase == ha.PhaseFenced || o.Peer.VRRP != "MASTER"))
	in := lease.Inputs{PeerHeard: peerHeard && !yielding, PeerSilent: silent}
	if yielding {
		in.PeerSilent = h.node.L + h.node.G + time.Second
	}
	view := h.node.View(now)
	h.active = o.VRRP == "MASTER"
	h.wanUp = o.WANPresent
	lv := &ha.LeaseView{}
	if h.active {
		h.takeover = false
		v := h.node.Evaluate(now, in)
		if !v.UseWAN && now >= h.Grace {
			lv.Fence = v.Reason
		}
		if h.stopping {
			lv.Fence = "the guard is stopping"
		}
		h.leaving = phase == ha.PhaseFenced || phase == ha.PhaseYield || h.stopping || lv.Fence != "" || o.Maint
		// the lease goes back only after the shared device is gone: the peer takes it at once and must not find the old holder still on the WAN (bed V23: the pivot can wait 5 s for its own rate limit)
		h.doRelease = h.leaving && h.node.Epoch() != 0 && !h.released && !o.WANPresent
		if !h.leaving {
			h.released = false
		}
	} else {
		// A standby in maintenance is demoted on purpose: it gives back a lease it still holds (a handover) and does not ask for one; otherwise both non-MASTER nodes would ask and
		// the one that still holds the epoch would keep winning (bed V23).
		// The same for a node that has just yielded (takeback) or been fenced: keepalived has already left MASTER, but the node is still giving the WAN away and must not take the lease back
		// from under the peer that is taking over (bed V23: the yielding secondary re-acquired its own lease and the primary was refused).
		giving := o.Maint || phase == ha.PhaseYield || phase == ha.PhaseFenced
		h.doRelease = giving && h.node.Epoch() != 0 && !h.released && !o.WANPresent
		if !giving {
			h.released = false
		}
		h.leaving = false
		h.takeover = !giving && (in.PeerSilent > h.node.L+h.node.G) && view.State == lease.ViewOperational
		if ok, why := h.node.MayBecomeActive(now, in); !ok {
			lv.Hold = why
			// A cold start with the witness down or young: both nodes are up, nobody is MASTER, so there is no failover to block, only a pair with no WAN. After the boot grace the
			// primary goes active without a grant; the witness's lease follows when it answers (an addition to the contract, for the owner's review: WITNESS-PLAN section 9).
			if vs := view.State; (vs == lease.ViewUnreachable || vs == lease.ViewStarting) && h.node.Self == "primary" && now >= h.Grace && o.Peer != nil && o.Peer.VRRP != "MASTER" {
				lv.Hold = ""
			}
		}
	}
	if b, err := json.Marshal(h.node.StatusDoc(now, in)); err == nil {
		lv.StatusJSON = string(b)
	}
	if st := view.State + " " + view.Cause; st != h.lastView {
		h.lastView = st
		h.logf("witness: " + st)
	}
	return lv
}

// Run is the request loop: a holder renews every R, a standby that wants the lease asks every R, a holder that gives the lease up releases it, any other standby probes every second.
// It ends with ctx.
func (h *LeaseHook) Run(ctx context.Context) {
	for ctx.Err() == nil {
		h.mu.Lock()
		active, takeover, rel, leaving := h.active, h.takeover, h.doRelease, h.leaving
		op, epoch := lease.OpProbe, uint64(0)
		switch {
		case rel:
			op, epoch = lease.OpRelease, h.node.Epoch()
		case active && !leaving:
			op, epoch = h.node.Op()
		case takeover:
			op = lease.OpAcquire
		}
		h.mu.Unlock()
		rep, err := h.client.Request(op, epoch)
		h.mu.Lock()
		switch {
		case err != nil:
			h.node.OnLoss()
			h.node.Tick(h.now())
		case op == lease.OpRelease:
			h.node.Release()
			h.released = true
			h.doRelease = false
			h.logf("witness: lease released (epoch " + strconv.FormatUint(epoch, 10) + ")")
		default:
			h.last = witness.Last{Boot: rep.Boot, Seq: rep.Seq, Seen: true}
			if rep.Kind == lease.KindRefuse && rep.Reason != h.lastRefuse { // the reason the witness gave, once per change: what the bed and an admin need to see
				h.lastRefuse = rep.Reason
				h.logf("witness: " + op + " refused: " + rep.Reason + " (mode " + rep.Mode + ")")
			} else if rep.Kind != lease.KindRefuse {
				h.lastRefuse = ""
			}
			h.node.OnReply(rep.TSend, rep.TRecv, lease.ReplyInfo{Kind: rep.Kind, Holder: rep.Holder, Reason: rep.Reason, Epoch: rep.Epoch, Mode: rep.Mode, Cause: rep.Cause,
				StateLost: rep.StateLost, StartLeft: rep.StartLeft, Boot: rep.Boot})
			h.node.Tick(h.now())
		}
		h.mu.Unlock()
		d := time.Second
		if (active && !leaving) || takeover || rel {
			d = lease.DefaultR
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
	}
}

// Notices listens for the witness's notice and hello on UDP port (the nodes listen on the witness's own port number) and feeds the verified ones to the node's view (contract 9.13).
func (h *LeaseHook) Notices(ctx context.Context, port int) {
	pc, err := net.ListenPacket("udp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		h.logf("witness: cannot listen for notices on udp " + strconv.Itoa(port) + ": " + err.Error())
		return
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, witness.MaxFrame+1)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		h.mu.Lock()
		f, cerr := witness.CheckNotice(h.keys, h.pair, buf[:n], time.Now(), h.last)
		if cerr == nil {
			now := h.now()
			switch f.Kind {
			case witness.KindNotice:
				h.last.Seq = f.Seq
				h.node.OnNotice(now, f.Cause)
				h.logf("witness: notice, faulted (" + f.Cause + ")")
			case witness.KindHello:
				h.node.OnHello(now, f.Boot, time.Duration(f.Start)*time.Millisecond)
				h.last = witness.Last{Boot: f.Boot, Seq: f.Seq, Seen: true}
				h.logf("witness: hello, new incarnation")
			}
		}
		h.mu.Unlock()
	}
}

// Epoch is the epoch this node holds at the witness (0 none).
func (h *LeaseHook) Epoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.node.Epoch()
}

// GracefulStop is the guard's stop (SIGTERM, contract 9.5): a holder is fenced first (the machine holds the node, keepalived goes BACKUP, the shared device goes), and only
// when it has stopped being MASTER (at most wait) does it give the lease back at the witness, so the peer can take it at once. A standby has nothing to give back. The guard
// keeps ticking meanwhile: the caller stops it afterwards.
func (h *LeaseHook) GracefulStop(wait time.Duration) {
	h.mu.Lock()
	h.stopping = true
	wasHolder, epoch := h.active, h.node.Epoch()
	h.mu.Unlock()
	if !wasHolder || epoch == 0 {
		return
	}
	// the knell and the release come after the node has stopped using the WAN: keepalived is no longer MASTER and the shared device is gone (the pivot can wait a few seconds for its
	// own rate limit: bed V23 saw the device still there when the lease was already released)
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		h.mu.Lock()
		still := h.active || h.wanUp
		h.mu.Unlock()
		if !still {
			break
		}
	}
	if _, err := h.client.Request(lease.OpRelease, epoch); err == nil {
		h.mu.Lock()
		h.node.Release()
		h.mu.Unlock()
		h.logf("witness: lease released at stop (epoch " + strconv.FormatUint(epoch, 10) + ")")
	}
	if h.Bye != nil && h.Bye() {
		h.logf("witness: the peer was told this guard is stopping")
	}
}
