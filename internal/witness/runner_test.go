// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"errors"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// scripted answers a Runner's requests in turn; the fake clock is advanced by the test.
type scripted struct {
	ops    []string
	epochs []uint64
	answer []func(op string, epoch uint64) (Reply, error)
}

func (s *scripted) Request(op string, epoch uint64) (Reply, error) {
	i := len(s.ops)
	s.ops, s.epochs = append(s.ops, op), append(s.epochs, epoch)
	return s.answer[i](op, epoch)
}

func TestRunner_RSW29_ActiveAcquiresThenRenewsAndAFailedWitnessKeepsTheWAN(t *testing.T) {
	var now time.Duration
	grantAt := func(ep uint64) func(string, uint64) (Reply, error) {
		return func(string, uint64) (Reply, error) {
			return Reply{Kind: lease.KindGrant, Holder: "a", Epoch: ep, TSend: now, TRecv: now + 5*time.Millisecond}, nil
		}
	}
	down := func(string, uint64) (Reply, error) { return Reply{}, ErrNoAnswer }
	req := &scripted{answer: []func(string, uint64) (Reply, error){grantAt(1), grantAt(1), down, down, down, down, down, down}}
	n := lease.NewNode("a", 0, 0)
	r := &Runner{Node: n, Req: req, Now: func() time.Duration { return now }}

	in := lease.Inputs{PeerHeard: true}
	for i := 0; i < 8; i++ {
		r.Step(true, false)
		now += 500 * time.Millisecond
		if v := n.Evaluate(now, in); !v.UseWAN {
			t.Fatalf("step %d: the active node lost the WAN: %+v", i, v)
		}
	}
	if req.ops[0] != lease.OpAcquire || req.epochs[0] != 0 || req.ops[1] != lease.OpRenew || req.epochs[1] != 1 {
		t.Errorf("first an acquire, then a renew at the granted epoch: %v %v", req.ops[:2], req.epochs[:2])
	}
	if s := n.Status(now); s.Reachable || s.Failures != 6 || s.Fence != 0 {
		t.Errorf("witness down: %+v", s)
	}
	// without the peer and without LAN life the lapsed lease finally fences
	if v := n.Evaluate(now, lease.Inputs{}); v.UseWAN || !v.Fence {
		t.Errorf("no lease, no peer, no LAN life must fence: %+v", v)
	}
}

func TestRunner_RSW29_StandbyProbesAndAcquiresOnlyToTakeOver(t *testing.T) {
	var now time.Duration
	info := func(string, uint64) (Reply, error) {
		return Reply{Kind: lease.KindInfo, Holder: "a", Epoch: 1, TSend: now, TRecv: now}, nil
	}
	grant := func(string, uint64) (Reply, error) {
		return Reply{Kind: lease.KindGrant, Holder: "b", Epoch: 2, TSend: now, TRecv: now}, nil
	}
	req := &scripted{answer: []func(string, uint64) (Reply, error){info, grant}}
	n := lease.NewNode("b", 0, 0)
	r := &Runner{Node: n, Req: req, Now: func() time.Duration { return now }}
	if op, ok := r.Step(false, false); op != lease.OpProbe || !ok {
		t.Errorf("a standby probes: %s %v", op, ok)
	}
	if ok, why := n.MayBecomeActive(now, lease.Inputs{PeerSilent: 5 * time.Second}); ok {
		t.Errorf("a probe is no grant: %s", why)
	}
	if op, _ := r.Step(false, true); op != lease.OpAcquire {
		t.Errorf("a standby that wants the lease acquires: %s", op)
	}
	if ok, why := n.MayBecomeActive(now, lease.Inputs{PeerSilent: 5 * time.Second}); !ok {
		t.Errorf("after the grant and a silent peer the standby may become active: %s", why)
	}
}

func TestRunner_RSW29_RefusalFencesAndTheNodeAcquiresAgain(t *testing.T) {
	var now time.Duration
	req := &scripted{answer: []func(string, uint64) (Reply, error){
		func(string, uint64) (Reply, error) {
			return Reply{Kind: lease.KindGrant, Holder: "a", Epoch: 1, TSend: now, TRecv: now}, nil
		},
		func(string, uint64) (Reply, error) {
			return Reply{Kind: lease.KindRefuse, Holder: "b", Epoch: 2, Reason: "stale epoch 1, current 2", TSend: now, TRecv: now}, nil
		},
		func(string, uint64) (Reply, error) { return Reply{}, errors.New("boom") },
	}}
	n := lease.NewNode("a", 0, 0)
	r := &Runner{Node: n, Req: req, Now: func() time.Duration { return now }}
	r.Step(true, false)
	n.Evaluate(now, lease.Inputs{})
	now += lease.DefaultR
	r.Step(true, false)
	if v := n.Evaluate(now, lease.Inputs{PeerHeard: true, LANLife: true}); v.UseWAN || !v.Fence {
		t.Fatalf("a stale-epoch node is fenced even with the peer and the LAN alive: %+v", v)
	}
	r.Step(true, false)
	if req.ops[2] != lease.OpAcquire {
		t.Errorf("after a refusal the node acquires, it does not renew: %v", req.ops)
	}
}
