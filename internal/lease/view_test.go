// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"strings"
	"testing"
	"time"
)

const sec = time.Second

func configured(cfg NodeConfig) *Node {
	n := NewNode("a", 0, 0)
	n.Configure(cfg)
	return n
}

func est(boot uint64, epoch uint64) ReplyInfo {
	return ReplyInfo{Kind: KindInfo, Mode: ModeEstablished, Boot: boot, Epoch: epoch}
}

func at(n *Node, t time.Duration, r ReplyInfo) {
	n.OnReply(t, t, r)
	n.Tick(t)
}

func TestView_RSW29_AbsentIsTodaysBehaviour(t *testing.T) {
	n := NewNode("a", 0, 0) // not configured: no witness
	if vi := n.View(0); vi.State != ViewAbsent {
		t.Fatalf("%+v", vi)
	}
	if ok, why := n.FailoverVerdict(0, Inputs{}); !ok || why != "" {
		t.Errorf("without a witness the guard's own rules decide: %v %q", ok, why)
	}
	n.OnNotice(0, CauseShutdown) // a notice means nothing without a witness
	n.Tick(time.Hour)
	if vi := n.View(time.Hour); vi.State != ViewAbsent {
		t.Errorf("%+v", vi)
	}
}

func TestView_RSW29_OperationalStartingUnreachable(t *testing.T) {
	n := configured(NodeConfig{})
	if vi := n.View(0); vi.State != ViewUnreachable {
		t.Errorf("a witness never heard is unreachable: %+v", vi)
	}
	n.Tick(0)
	at(n, sec, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 7, StartLeft: 20 * sec})
	if vi := n.View(sec); vi.State != ViewStarting || vi.StartLeft != 20*sec {
		t.Errorf("startup: %+v", vi)
	}
	if ok, why := n.FailoverVerdict(sec, Inputs{}); ok || why != "witness starting (20 s left)" {
		t.Errorf("starting blocks: %v %q", ok, why)
	}
	at(n, 2*sec, est(7, 3))
	if vi := n.View(2 * sec); vi.State != ViewOperational {
		t.Errorf("established: %+v", vi)
	}
	cases := []struct {
		name  string
		in    Inputs
		allow bool
		why   string
	}{
		{"operational, peer silent: failover possible", Inputs{PeerSilent: 5 * sec}, true, ""},
		{"operational, peer heard: not by itself", Inputs{PeerHeard: true}, false, "peer is heard"},
	}
	for _, c := range cases {
		if ok, why := n.FailoverVerdict(3*sec, c.in); ok != c.allow || why != c.why {
			t.Errorf("%s: %v %q", c.name, ok, why)
		}
	}
	n.Tick(10 * sec) // 8 s since the last answer
	if vi := n.View(10 * sec); vi.State != ViewUnreachable {
		t.Errorf("silent: %+v", vi)
	}
	if ok, why := n.FailoverVerdict(10*sec, Inputs{}); ok || why != "witness unreachable" {
		t.Errorf("unreachable blocks failover (owner, question 1): %v %q", ok, why)
	}
}

func TestView_RSW29_FaultedRevertsToTodaysFailoverAndTheHolderIsNotFenced(t *testing.T) {
	n := configured(NodeConfig{})
	n.OnReply(0, 0, ReplyInfo{Kind: KindGrant, Holder: "a", Mode: ModeEstablished, Boot: 1, Epoch: 1})
	at(n, 0, ReplyInfo{Kind: KindGrant, Holder: "a", Mode: ModeEstablished, Boot: 1, Epoch: 1})
	// the lease lapses, the witness is up and says it is faulted: the node is not fenced for a witness that cannot operate
	at(n, 5*sec, ReplyInfo{Kind: KindRefuse, Holder: "", Mode: ModeFaulted, Cause: CauseStateWrite, Reason: "faulted: state-write", Boot: 1, Epoch: 1})
	vi := n.View(5 * sec)
	if vi.State != ViewFaulted || vi.Cause != CauseStateWrite {
		t.Fatalf("%+v", vi)
	}
	if v := n.Evaluate(5*sec, Inputs{}); !v.UseWAN || v.Fence || !strings.Contains(v.Reason, "state-write") {
		t.Errorf("a faulted witness must not fence the holder: %+v", v)
	}
	if ok, _ := n.FailoverVerdict(5*sec, Inputs{}); !ok {
		t.Error("faulted: today's failover applies, no block")
	}
	if ok, why := n.MayBecomeActive(5*sec, Inputs{PeerSilent: time.Hour}); !ok || !strings.Contains(why, "today's rules") {
		t.Errorf("a standby with a faulted witness is back to today's rules: %v %q", ok, why)
	}
	// recovery: three established answers at least 3 s apart; fewer is still faulted
	at(n, 10*sec, est(1, 1))
	at(n, 11*sec, est(1, 1)) // less than 3 s after the first: not counted
	at(n, 14*sec, est(1, 1))
	if n.View(14*sec).State != ViewFaulted {
		t.Fatal("two good answers are not enough")
	}
	at(n, 17*sec, est(1, 1))
	if vi := n.View(17 * sec); vi.State != ViewOperational {
		t.Errorf("after three good answers: %+v", vi)
	}
	// a refusal from a witness that is not established is no fence either
	m := configured(NodeConfig{})
	m.OnReply(0, 0, ReplyInfo{Kind: KindGrant, Holder: "a", Mode: ModeEstablished, Boot: 1, Epoch: 1})
	at(m, 3*sec, ReplyInfo{Kind: KindRefuse, Holder: "a", Mode: ModeStartup, Reason: "starting, 20 s left", Boot: 2, Epoch: 1, StartLeft: 20 * sec})
	if v := m.Evaluate(500*time.Millisecond, Inputs{}); !v.UseWAN {
		t.Errorf("a startup refusal must not end the lease: %+v", v)
	}
}

func TestView_RSW29_NoticeAndHello(t *testing.T) {
	n := configured(NodeConfig{})
	at(n, 0, est(1, 1))
	n.OnNotice(sec, CauseShutdownPlanned)
	if vi := n.View(sec); vi.State != ViewFaulted || vi.Cause != CauseShutdownPlanned {
		t.Fatalf("a notice is faulted with its cause at once: %+v", vi)
	}
	n.Tick(sec + 2*time.Hour) // nothing times a notice out: the pair stays on today's behaviour
	if n.View(sec+2*time.Hour).State != ViewFaulted {
		t.Error("faulted-with-cause stays until the hello")
	}
	n.OnHello(3*time.Hour, 9, 30*sec)
	if vi := n.View(3 * time.Hour); vi.State != ViewStarting || vi.StartLeft != 30*sec {
		t.Errorf("after the hello: starting: %+v", vi)
	}
	at(n, 3*time.Hour+31*sec, est(9, 1))
	if n.View(3*time.Hour+31*sec).State != ViewOperational {
		t.Error("then operational")
	}
	// a stopping witness answering is the same path as its notice
	m := configured(NodeConfig{})
	at(m, 0, ReplyInfo{Kind: KindRefuse, Mode: ModeStopping, Boot: 1})
	if vi := m.View(0); vi.State != ViewFaulted || vi.Cause != CauseShutdown {
		t.Errorf("%+v", vi)
	}
	// the first answer of a new boot also ends an announced stop
	at(m, 10*sec, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 2, StartLeft: 20 * sec})
	if vi := m.View(10 * sec); vi.State != ViewStarting {
		t.Errorf("%+v", vi)
	}
}

func TestView_RSW29_OnUnreachableBlockOrRevert(t *testing.T) {
	cases := []struct {
		name   string
		cfg    NodeConfig
		silent time.Duration
		state  string
		cause  string
		block  bool
	}{
		{"block (default): an hour of silence is still unreachable and blocked", NodeConfig{}, time.Hour, ViewUnreachable, "", true},
		{"revert: not yet after 9 min", NodeConfig{OnUnreachable: OnUnreachableRevert, RevertAfter: 10 * time.Minute}, 9 * time.Minute, ViewUnreachable, "", true},
		{"revert: faulted with cause unreachable-timeout after 10 min", NodeConfig{OnUnreachable: OnUnreachableRevert, RevertAfter: 10 * time.Minute}, 10 * time.Minute, ViewFaulted, CauseUnreachableTimeout, false},
		{"revert with no revert_after uses 10 min", NodeConfig{OnUnreachable: OnUnreachableRevert}, 10 * time.Minute, ViewFaulted, CauseUnreachableTimeout, false},
	}
	for _, c := range cases {
		n := configured(c.cfg)
		at(n, 0, est(1, 1))
		for tm := 5 * sec; tm <= c.silent; tm += 5 * sec {
			n.Tick(tm)
		}
		vi := n.View(c.silent)
		ok, _ := n.FailoverVerdict(c.silent, Inputs{})
		if vi.State != c.state || vi.Cause != c.cause || ok == c.block {
			t.Errorf("%s: %+v failover allowed=%v", c.name, vi, ok)
		}
	}
	// the first answer ends the timeout fault
	n := configured(NodeConfig{OnUnreachable: OnUnreachableRevert, RevertAfter: time.Minute})
	at(n, 0, est(1, 1))
	for tm := 5 * sec; tm <= 2*time.Minute; tm += 5 * sec {
		n.Tick(tm)
	}
	if n.View(2*time.Minute).State != ViewFaulted {
		t.Fatal("reverted")
	}
	at(n, 2*time.Minute+sec, est(1, 1))
	if vi := n.View(2*time.Minute + sec); vi.State != ViewOperational {
		t.Errorf("the first valid answer returns the node to operational: %+v", vi)
	}
	// a witness never heard at all, with revert, also reverts (the clock starts at the first tick)
	m := configured(NodeConfig{OnUnreachable: OnUnreachableRevert, RevertAfter: time.Minute})
	for tm := time.Duration(0); tm <= 90*sec; tm += 5 * sec {
		m.Tick(tm)
	}
	if m.View(90*sec).State != ViewFaulted {
		t.Error("a witness that never answered reverts after revert_after")
	}
}

func TestView_RSW29_HolderFencesWhenWitnessAndPeerAreLostButNotWhenFaultedOrAbsent(t *testing.T) {
	cases := []struct {
		name  string
		setup func() *Node
		in    Inputs
		now   time.Duration
		use   bool
		fence bool
	}{
		{"operational, lease valid", func() *Node { n := configured(NodeConfig{}); grantAt(n, 0, 0, 1); return n }, Inputs{}, 500 * time.Millisecond, true, false},
		{"lease lapsed, witness silent, peer heard: keep", func() *Node { n := configured(NodeConfig{}); grantAt(n, 0, 0, 1); return n }, Inputs{PeerHeard: true}, 5 * sec, true, false},
		{"lease lapsed, witness and peer silent: fence even with LAN life (owner, question 2)", func() *Node { n := configured(NodeConfig{}); grantAt(n, 0, 0, 1); return n }, Inputs{LANLife: true}, 5 * sec, false, true},
		{"the same with no witness configured (legacy): LAN life keeps it", func() *Node { n := NewNode("a", 0, 0); grantAt(n, 0, 0, 1); return n }, Inputs{LANLife: true}, 5 * sec, true, false},
		{"lease lapsed, witness faulted, peer silent: today's rule, no fence", func() *Node {
			n := configured(NodeConfig{})
			grantAt(n, 0, 0, 1)
			n.OnNotice(sec, CauseShutdown)
			return n
		}, Inputs{}, 5 * sec, true, false},
		{"lease lapsed, witness starting, nobody else: fence", func() *Node {
			n := configured(NodeConfig{})
			grantAt(n, 0, 0, 1)
			at(n, 3*sec, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 2, StartLeft: 10 * sec})
			return n
		}, Inputs{}, 4 * sec, false, true},
	}
	for _, c := range cases {
		n := c.setup()
		if c.name != "the same with no witness configured (legacy): LAN life keeps it" {
			n.Evaluate(100*time.Millisecond, Inputs{PeerHeard: true}) // using the WAN before
		} else {
			n.Evaluate(100*time.Millisecond, Inputs{})
		}
		v := n.Evaluate(c.now, c.in)
		if v.UseWAN != c.use || v.Fence != c.fence {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	// a refusal from an established witness fences at once, as before
	n := configured(NodeConfig{})
	grantAt(n, 0, 0, 3)
	n.Evaluate(100*time.Millisecond, Inputs{})
	at(n, sec, ReplyInfo{Kind: KindRefuse, Holder: "b", Mode: ModeEstablished, Boot: 1, Epoch: 4, Reason: "stale epoch 3, current 4"})
	if v := n.Evaluate(sec, Inputs{PeerHeard: true}); v.UseWAN || !v.Fence {
		t.Errorf("an established witness's refusal fences: %+v", v)
	}
}

func grantAt(n *Node, send, now time.Duration, epoch uint64) {
	n.OnReply(send, now, ReplyInfo{Kind: KindGrant, Holder: n.Self, Mode: ModeEstablished, Boot: 1, Epoch: epoch})
}

func TestView_RSW29_CrashLoopAndFlappingAreFaulted(t *testing.T) {
	// crash loop: the witness's boot id changes three times within 10 minutes
	n := configured(NodeConfig{})
	at(n, 0, est(1, 1))
	at(n, 60*sec, est(2, 1))
	at(n, 120*sec, est(3, 1))
	if n.View(120*sec).State != ViewOperational {
		t.Fatal("two restarts are not a crash loop")
	}
	at(n, 180*sec, est(4, 1))
	if vi := n.View(180 * sec); vi.State != ViewFaulted || vi.Cause != CauseRestarting {
		t.Fatalf("three restarts in 10 minutes: %+v", vi)
	}
	n.Tick(180*sec + 5*time.Minute) // hold-down passed but the window still holds three boots
	if n.View(180*sec+5*time.Minute).State != ViewFaulted {
		t.Error("a crash loop does not end while the three restarts are inside the window")
	}
	at(n, 180*sec+11*time.Minute, est(4, 1))
	if vi := n.View(180*sec + 11*time.Minute); vi.State != ViewOperational {
		t.Errorf("quiet for the window: %+v", vi)
	}
	// flapping: the mode changes three times in 10 minutes
	m := configured(NodeConfig{})
	at(m, 0, est(1, 1))
	at(m, 10*sec, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 1})
	at(m, 20*sec, est(1, 1))
	if m.View(20*sec).State == ViewFaulted {
		t.Fatal("two changes are not flapping")
	}
	at(m, 30*sec, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 1})
	if vi := m.View(30 * sec); vi.State != ViewFaulted || vi.Cause != CauseFlapping {
		t.Errorf("%+v", vi)
	}
	// answered/silent flapping: six transitions inside two minutes
	f := configured(NodeConfig{})
	tm := time.Duration(0)
	at(f, tm, est(1, 1))
	for i := 0; i < 4; i++ {
		tm += 10 * sec
		f.Tick(tm) // silent
		tm += sec
		at(f, tm, est(1, 1)) // answers again
	}
	if vi := f.View(tm); vi.State != ViewFaulted || vi.Cause != CauseFlapping {
		t.Errorf("answered/silent flapping: %+v", vi)
	}
}

func TestView_RSW29_EpochRegressionIsFaultedUntilTheWitnessRestarts(t *testing.T) {
	n := configured(NodeConfig{})
	n.SetFloor(7)
	at(n, 0, est(1, 3)) // established, below the floor
	if vi := n.View(0); vi.State != ViewFaulted || vi.Cause != CauseEpochWentBack {
		t.Fatalf("%+v", vi)
	}
	if n.Floor() != 7 {
		t.Errorf("the floor never goes down: %d", n.Floor())
	}
	at(n, 10*sec, est(1, 3))
	if n.View(10*sec).State != ViewFaulted {
		t.Error("the same incarnation stays faulted")
	}
	// the witness restarts, adopts the node's epoch in startup, and is established again at 7
	at(n, 20*sec, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 2, Epoch: 3, StartLeft: 10 * sec})
	if vi := n.View(20 * sec); vi.State != ViewStarting {
		t.Errorf("a startup answer below the floor is no regression: %+v", vi)
	}
	at(n, 40*sec, est(2, 7))
	if vi := n.View(40 * sec); vi.State != ViewOperational || n.Floor() != 7 {
		t.Errorf("%+v floor %d", vi, n.Floor())
	}
	// the floor rises with the epochs seen
	at(n, 50*sec, est(2, 9))
	if n.Floor() != 9 {
		t.Errorf("floor %d, want 9", n.Floor())
	}
	// state_lost is carried to the view (AL-WIT-4)
	at(n, 60*sec, ReplyInfo{Kind: KindInfo, Mode: ModeEstablished, Boot: 2, Epoch: 9, StateLost: true})
	if !n.View(60 * sec).StateLost {
		t.Error("state_lost must reach the view")
	}
}

func TestStatusDoc_RSW29_ContractLines(t *testing.T) {
	n := configured(NodeConfig{})
	if got := n.StatusDoc(0, Inputs{}).Lines(); got[0] != "witness:  unreachable (since 0 s)" || got[2] != "failover: blocked (witness unreachable)" {
		t.Errorf("%q", got)
	}
	n.OnReply(0, 0, ReplyInfo{Kind: KindInfo, Mode: ModeStartup, Boot: 1, StartLeft: 18 * sec})
	if got := n.StatusDoc(sec, Inputs{}).Lines(); got[0] != "witness:  starting (18 s left)" || got[2] != "failover: blocked (witness starting (18 s left))" {
		t.Errorf("%q", got)
	}
	grantAt(n, 2*sec, 2*sec, 7)
	d := n.StatusDoc(2*sec+200*time.Millisecond, Inputs{PeerHeard: true})
	got := d.Lines()
	if got[0] != "witness:  operational" || got[1] != "lease:    holder a, epoch 7, 800 ms left" || got[2] != "failover: blocked (peer is heard)" || d.Renewals != 1 {
		t.Errorf("%q %+v", got, d)
	}
	n.OnNotice(3*sec, CauseShutdownPlanned)
	if got := n.StatusDoc(5*sec, Inputs{}).Lines(); got[0] != "witness:  faulted (shutdown-planned)" || got[2] != "failover: allowed" {
		t.Errorf("%q", got)
	}
}
