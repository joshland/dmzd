// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"strings"
	"testing"
	"time"
)

func grant(n *Node, send, now time.Duration, epoch uint64) {
	n.OnAnswer(send, now, KindGrant, n.Self, epoch, "")
}

func TestNode_RSW23_UseWANWhileTheWitnessLeaseIsValid(t *testing.T) {
	cases := []struct {
		name string
		now  time.Duration
		in   Inputs
		want bool
		why  string
	}{
		{"valid lease", 900 * ms, Inputs{}, true, "witness lease valid"},
		{"lease ends at t_send+L, peer silent, no LAN life: fence", 1100 * ms, Inputs{}, false, "no witness lease"},
		{"lapsed, peer heard: keep (Q-LEASE-6 rule 1)", 5 * time.Second, Inputs{PeerHeard: true}, true, "peer alive"},
		{"lapsed, LAN shows life: keep (R-SW-28)", 5 * time.Second, Inputs{LANLife: true}, true, "LAN life"},
	}
	for _, c := range cases {
		n := NewNode("a", 0, 0)
		grant(n, 100*ms, 110*ms, 1)
		v := n.Evaluate(c.now, c.in)
		if v.UseWAN != c.want || !strings.Contains(v.Reason, c.why) {
			t.Errorf("%s: %+v, want use=%v reason ~ %q", c.name, v, c.want, c.why)
		}
	}
}

func TestNode_RSW23_FenceIsCountedOnceAndRecovers(t *testing.T) {
	n := NewNode("a", 0, 0)
	grant(n, 0, 5*ms, 1)
	if v := n.Evaluate(500*ms, Inputs{}); !v.UseWAN || v.Fence {
		t.Fatalf("valid lease: %+v", v)
	}
	if v := n.Evaluate(1200*ms, Inputs{}); v.UseWAN || !v.Fence {
		t.Fatalf("the lease ended: want a fence, got %+v", v)
	}
	if v := n.Evaluate(1300*ms, Inputs{}); v.UseWAN || v.Fence {
		t.Fatalf("still fenced, no second fence: %+v", v)
	}
	if n.Fences() != 1 {
		t.Errorf("fences = %d, want 1", n.Fences())
	}
	grant(n, 1400*ms, 1405*ms, 1) // the witness answers again
	if v := n.Evaluate(1500*ms, Inputs{}); !v.UseWAN {
		t.Errorf("a fresh grant must let the node use the WAN again: %+v", v)
	}
}

func TestNode_RSW23_RefusalFencesAtOnceEvenWithPeerAndLANAlive(t *testing.T) {
	// a stale-epoch node: the witness is up and says no; none of the fallbacks of a silent witness apply
	n := NewNode("a", 0, 0)
	grant(n, 0, 5*ms, 3)
	n.Evaluate(100*ms, Inputs{})
	n.OnAnswer(200*ms, 205*ms, KindRefuse, "b", 4, "stale epoch 3, current 4")
	v := n.Evaluate(210*ms, Inputs{PeerHeard: true, LANLife: true})
	if v.UseWAN || !v.Fence || !strings.Contains(v.Reason, "stale epoch") {
		t.Errorf("refusal must fence now: %+v", v)
	}
	if op, ep := n.Op(); op != OpAcquire || ep != 0 {
		t.Errorf("after a refusal the node must acquire again, not renew: %s %d", op, ep)
	}
	n.OnAnswer(300*ms, 305*ms, KindGrant, "a", 5, "") // b is gone, the promise ended
	if v := n.Evaluate(310*ms, Inputs{}); !v.UseWAN {
		t.Errorf("acquired again: %+v", v)
	}
	if op, ep := n.Op(); op != OpRenew || ep != 5 {
		t.Errorf("holding epoch 5 the node renews: %s %d", op, ep)
	}
}

func TestNode_RSW29_WitnessDownNeverTakesTheWANDown(t *testing.T) {
	// Q-LEASE-6 rule 1: the witness stops answering; the holder keeps the WAN for as long as the peer or the LAN lives
	n := NewNode("a", 0, 0)
	grant(n, 0, 5*ms, 1)
	for now := 100 * ms; now < 60*time.Second; now += 100 * ms {
		v := n.Evaluate(now, Inputs{PeerHeard: now%(200*ms) == 0, LANLife: now%(200*ms) != 0})
		if !v.UseWAN {
			t.Fatalf("at %v the holder lost the WAN with the witness down but peer or LAN alive: %+v", now, v)
		}
	}
	if n.Fences() != 0 {
		t.Errorf("fences = %d, want 0", n.Fences())
	}
	if ok, why := n.Failover(60 * time.Second); ok || !strings.Contains(why, "unreachable") {
		t.Errorf("failover with the witness down: %v %q, want impossible, witness unreachable", ok, why)
	}
}

func TestNode_RSW29_FailoverNeedsAReachableWitnessAndAGrant(t *testing.T) {
	silent := Inputs{PeerSilent: 2 * time.Second}
	cases := []struct {
		name  string
		setup func(n *Node)
		now   time.Duration
		in    Inputs
		want  bool
		why   string
	}{
		{"witness never answered", func(n *Node) {}, time.Second, silent, false, "witness unreachable"},
		{"witness answered, no grant yet", func(n *Node) { n.OnAnswer(0, 5*ms, KindInfo, "a", 1, "") }, time.Second, silent, false, "no witness grant"},
		{"witness answered, held by the other", func(n *Node) { n.OnAnswer(0, 5*ms, KindRefuse, "a", 1, "held by a") }, time.Second, silent, false, "no witness grant"},
		{"grant but the peer is heard", func(n *Node) { grant(n, 0, 5*ms, 2) }, 500 * ms, Inputs{PeerHeard: true, PeerSilent: 2 * time.Second}, false, "peer heard"},
		{"grant but the peer was silent for no more than L+G", func(n *Node) { grant(n, 0, 5*ms, 2) }, 500 * ms, Inputs{PeerSilent: 1500 * ms}, false, "peer heard or silent"},
		{"grant and the peer silent for more than L+G", func(n *Node) { grant(n, 0, 5*ms, 2) }, 500 * ms, Inputs{PeerSilent: 1501 * ms}, true, "epoch 2"},
		{"grant but the witness went quiet since", func(n *Node) { grant(n, 0, 5*ms, 2) }, 4 * time.Second, silent, false, "witness unreachable"},
	}
	for _, c := range cases {
		n := NewNode("b", 0, 0)
		c.setup(n)
		ok, why := n.MayBecomeActive(c.now, c.in)
		if ok != c.want || !strings.Contains(why, c.why) {
			t.Errorf("%s: %v %q, want %v ~ %q", c.name, ok, why, c.want, c.why)
		}
	}
}

func TestNode_RSW31_StatusLine(t *testing.T) {
	n := NewNode("a", 0, 0)
	s := n.Status(0)
	if s.Reachable || !strings.HasPrefix(s.Failover, "impossible (witness unreachable") {
		t.Errorf("before any answer: %+v", s)
	}
	grant(n, 100*ms, 110*ms, 7)
	s = n.Status(300 * ms)
	if !s.Reachable || s.Epoch != 7 || s.Holder != "a" || s.RemainingMS != 800 || s.Renewals != 1 || s.Failover != "possible" {
		t.Errorf("after a grant: %+v", s)
	}
	n.OnLoss()
	if n.Status(300*ms).Failures != 1 {
		t.Error("a lost request must be counted")
	}
}

func TestNode_RSW25_GrantAgesFromTheRequestNotTheAnswer(t *testing.T) {
	n := NewNode("a", 0, 0)
	grant(n, 100*ms, 900*ms, 1) // a slow answer: the lease still ends at 1100 ms
	if v := n.Evaluate(1099*ms, Inputs{}); !v.UseWAN {
		t.Error("valid until t_send+L")
	}
	if v := n.Evaluate(1100*ms, Inputs{}); v.UseWAN {
		t.Error("ended at t_send+L, not at the arrival of the answer plus L")
	}
}
