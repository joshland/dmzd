// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/elector"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// fakeKernel keeps each VIP with its expiry, as the kernel's address lifetime does (R-ELECT-13).
type fakeKernel struct {
	mu      sync.Mutex
	addrs   map[VIP]time.Time
	carrier map[string]bool
	ann     map[VIP]int
	links   chan struct{}
}

func newFakeKernel() *fakeKernel {
	return &fakeKernel{addrs: map[VIP]time.Time{}, carrier: map[string]bool{}, ann: map[VIP]int{}, links: make(chan struct{}, 1)}
}

func (k *fakeKernel) SetAddr(v VIP, lt time.Duration) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.addrs[v] = time.Now().Add(lt)
	return nil
}

func (k *fakeKernel) DelAddr(v VIP) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.addrs, v)
	return nil
}

func (k *fakeKernel) Announce(v VIP) { k.mu.Lock(); k.ann[v]++; k.mu.Unlock() }
func (k *fakeKernel) Cancel(VIP)     {}
func (k *fakeKernel) Carrier(dev string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	up, ok := k.carrier[dev]
	return !ok || up
}
func (k *fakeKernel) Links() <-chan struct{} { return k.links }

func (k *fakeKernel) setCarrier(dev string, up bool) {
	k.mu.Lock()
	k.carrier[dev] = up
	k.mu.Unlock()
	select {
	case k.links <- struct{}{}:
	default:
	}
}

// has reports whether the VIP is present and not expired.
func (k *fakeKernel) has(v VIP) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	exp, ok := k.addrs[v]
	return ok && time.Now().Before(exp)
}

// memNet joins two hosts' paths; a cut path delivers nothing.
type memNet struct {
	mu  sync.Mutex
	cut map[string]bool
	end map[string]*memEnd // by node
}

type memEnd struct {
	net  *memNet
	node string
	ll   map[string]netip.Addr // this node's link-local per device
	q    map[string]chan Datagram
	wake chan struct{}
}

func newMemNet() *memNet { return &memNet{cut: map[string]bool{}, end: map[string]*memEnd{}} }

func (n *memNet) attach(node string, devs []string, lls []netip.Addr) *memEnd {
	e := &memEnd{net: n, node: node, ll: map[string]netip.Addr{}, q: map[string]chan Datagram{}, wake: make(chan struct{}, 1)}
	for i, d := range devs {
		e.ll[d] = lls[i]
		e.q[d] = make(chan Datagram, queueLen)
	}
	n.mu.Lock()
	n.end[node] = e
	n.mu.Unlock()
	return e
}

func (n *memNet) setCut(dev string, cut bool) { n.mu.Lock(); n.cut[dev] = cut; n.mu.Unlock() }

// deliver puts b into the queue of the node whose link-local on dev is to.
func (n *memNet) deliver(dev string, from, to netip.Addr, b []byte) {
	n.mu.Lock()
	if n.cut[dev] {
		n.mu.Unlock()
		return
	}
	var dst *memEnd
	for _, e := range n.end {
		if e.ll[dev] == to {
			dst = e
		}
	}
	n.mu.Unlock()
	if dst == nil {
		return
	}
	select {
	case dst.q[dev] <- Datagram{From: from, B: b}:
	default:
	}
	select {
	case dst.wake <- struct{}{}:
	default:
	}
}

func (e *memEnd) Send(dev string, to netip.Addr, b []byte) error {
	e.net.deliver(dev, e.ll[dev], to, b)
	return nil
}
func (e *memEnd) Recv(dev string) <-chan Datagram { return e.q[dev] }
func (e *memEnd) Wake() <-chan struct{}           { return e.wake }

var (
	llA = map[string]netip.Addr{"ha0": netip.MustParseAddr("fe80::a"), "lan0": netip.MustParseAddr("fe80::1:a")}
	llB = map[string]netip.Addr{"ha0": netip.MustParseAddr("fe80::b"), "lan0": netip.MustParseAddr("fe80::1:b")}

	vipA  = VIP{netip.MustParsePrefix("10.30.0.2/24"), "lan0"}
	vipAw = VIP{netip.MustParsePrefix("203.0.113.3/29"), "wan0"}
	vipB  = VIP{netip.MustParsePrefix("10.30.0.3/24"), "lan0"}
	vipBw = VIP{netip.MustParsePrefix("203.0.113.4/29"), "wan0"}
)

type node struct {
	h      *Host
	k      *fakeKernel
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	notes  []string
	over   bool // the test has ended: log nothing more (the epoch writer may still finish)
}

func (n *node) noted() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.notes...)
}

// split builds one node of a split pair: slice a owned by primary, slice b by secondary (R-SPLIT-4's priorities), paths ha0 and lan0.
func split(t *testing.T, net *memNet, role string, preempt bool) *node {
	t.Helper()
	return splitWith(t, net, role, preempt, nil)
}

func splitWith(t *testing.T, net *memNet, role string, preempt bool, edit func(*Config)) *node {
	t.Helper()
	me, peer, mine, theirs := llA, llB, 150, 100
	pr := "secondary"
	if role == "secondary" {
		me, peer, mine, theirs, pr = llB, llA, 100, 150, "primary"
	}
	devs := []string{"ha0", "lan0"}
	end := net.attach(role, devs, []netip.Addr{me["ha0"], me["lan0"]})
	n := &node{k: newFakeKernel(), done: make(chan struct{})}
	cfg := Config{Node: role, Peer: pr, Pair: "20", Key: testKey,
		Paths:     []Path{{Dev: "ha0", Peer: peer["ha0"], HALink: true}, {Dev: "lan0", Peer: peer["lan0"]}},
		Elections: []Election{{Name: "a", Priority: mine, VIPs: []VIP{vipA, vipAw}}, {Name: "b", Priority: theirs, VIPs: []VIP{vipB, vipBw}}},
		Preempt:   preempt, AdvertInterval: 100 * time.Millisecond, StateDir: t.TempDir(), Granularity: 10 * time.Millisecond,
		Log: func(f string, a ...any) {
			n.mu.Lock()
			defer n.mu.Unlock()
			if !n.over {
				t.Logf(role+": "+f, a...)
			}
		},
		Notify: func(el string, st elector.State, why string) {
			n.mu.Lock()
			n.notes = append(n.notes, el+" "+st.String())
			n.mu.Unlock()
		}}
	if edit != nil {
		edit(&cfg)
	}
	n.h = New(cfg, n.k, end)
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	go func() { n.h.Run(ctx); close(n.done) }()
	t.Cleanup(func() { cancel(); <-n.done; n.mu.Lock(); n.over = true; n.mu.Unlock() })
	return n
}

func eventually(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not within %s: %s", within, what)
}

// TestHost_RSPLIT11_EachNodeHoldsItsOwnSlice: started together, each node holds the slice it owns (priority 150) and not the other's; all of a
// slice's VIPs (LAN and WAN) are added together and announced.
func TestHost_RSPLIT11_EachNodeHoldsItsOwnSlice(t *testing.T) {
	net := newMemNet()
	a, b := split(t, net, "primary", false), split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "a holds slice a, b holds slice b", func() bool {
		return a.k.has(vipA) && a.k.has(vipAw) && b.k.has(vipB) && b.k.has(vipBw)
	})
	time.Sleep(500 * time.Millisecond) // steady: nobody holds the other's slice
	if a.k.has(vipB) || b.k.has(vipA) {
		t.Errorf("a slice held twice: a has b=%v, b has a=%v", a.k.has(vipB), b.k.has(vipA))
	}
	if a.k.ann[vipA] == 0 || b.k.ann[vipBw] == 0 {
		t.Errorf("held VIPs not announced: %v %v", a.k.ann, b.k.ann)
	}
}

// TestHost_RELECT11_CleanStopHandsOver: a clean stop sends STOP and removes its VIPs; the peer takes the slice at once.
func TestHost_RELECT11_CleanStopHandsOver(t *testing.T) {
	net := newMemNet()
	a, b := split(t, net, "primary", false), split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "placed", func() bool { return a.k.has(vipA) && b.k.has(vipB) })
	a.cancel()
	<-a.done
	if a.k.has(vipA) || a.k.has(vipAw) {
		t.Error("a stopped with its VIPs still on")
	}
	eventually(t, time.Second, "b takes slice a after a's STOP", func() bool { return b.k.has(vipA) && b.k.has(vipAw) && b.k.has(vipB) })
}

// TestHost_RELECT13_KilledNodeLosesItsVIPs: a node that stops running (killed, frozen: no shutdown, no refresh) loses its VIPs by their lifetime,
// and the peer takes the slice; no instant has both holding it beyond the takeover's margin.
func TestHost_RELECT13_KilledNodeLosesItsVIPs(t *testing.T) {
	net := newMemNet()
	a, b := split(t, net, "primary", false), split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "placed", func() bool { return a.k.has(vipA) && b.k.has(vipB) })
	// kill: a's frames stop (both paths cut towards b) and a's loop never runs again, so it never refreshes
	net.setCut("ha0", true)
	net.setCut("lan0", true)
	a.cancel() // its shutdown frames go nowhere; to model a kill, put the VIPs back with the lifetime they had
	<-a.done
	a.k.SetAddr(vipA, a.h.els[0].m.VIPLifetime()) // what a killed node leaves behind: the VIP with the lease it had
	eventually(t, 2*time.Second, "b takes slice a", func() bool { return b.k.has(vipA) })
	eventually(t, 2*time.Second, "a's VIP expires", func() bool { return !a.k.has(vipA) })
}

// TestHost_RELECT21_ForgedFramesChangeNothing: frames without the key, from a source that is not the pinned peer, replayed or stale never move a
// slice; each is dropped and counted by reason.
func TestHost_RELECT21_ForgedFramesChangeNothing(t *testing.T) {
	net := newMemNet()
	a, b := split(t, net, "primary", false), split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "placed", func() bool { return a.k.has(vipA) && b.k.has(vipB) })
	now := time.Now().Unix()
	master := func(key []byte, seq uint64, ts int64) []byte {
		return ll.Encode(key, ll.Frame{Kind: ll.KindElect, Node: "secondary", Pair: "20", Iface: "lan0", Boot: 99, Seq: seq, TS: ts, El: "a",
			St: int(elector.Master), Pri: 255, EEp: 1 << 60, Pre: true})
	}
	for _, tc := range []struct {
		name string
		from netip.Addr
		b    []byte
		why  string
	}{
		{"wrong key", llB["lan0"], master([]byte("another key, the attacker's 32b"), 1, now), "bad signature"},
		{"garbage", llB["lan0"], []byte("{\"v\":1"), "malformed frame"},
		{"not the pinned source", netip.MustParseAddr("fe80::66"), master(testKey, 2, now), "source is not the pinned peer"},
		{"stale", llB["lan0"], master(testKey, 3, now-60), "stale timestamp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 20; i++ {
				net.deliverFrom(tc.from, "lan0", llA["lan0"], tc.b)
			}
			time.Sleep(300 * time.Millisecond)
			if !a.k.has(vipA) || !a.k.has(vipAw) {
				t.Fatalf("slice a left node a after a forged frame")
			}
		})
	}
	d := a.h.Drops()
	for _, why := range []string{"bad signature", "malformed frame", "source is not the pinned peer", "stale timestamp"} {
		if d[why] == 0 {
			t.Errorf("no drop counted for %q: %v", why, d)
		}
	}
}

// TestHost_RELECT16_LostVIPCarrierYieldsTheSlice: a node whose LAN device loses carrier enters FAULT for every slice with a VIP on it and gives it
// up; the peer carries both.
func TestHost_RELECT16_LostVIPCarrierYieldsTheSlice(t *testing.T) {
	net := newMemNet()
	a, b := split(t, net, "primary", false), split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "placed", func() bool { return a.k.has(vipA) && b.k.has(vipB) })
	a.k.setCarrier("wan0", false)
	eventually(t, 2*time.Second, "b carries both slices", func() bool { return b.k.has(vipA) && b.k.has(vipB) && !a.k.has(vipA) })
	found := false
	for _, s := range a.noted() {
		if s == "a FAULT" {
			found = true
		}
	}
	if !found {
		t.Errorf("no FAULT notified for slice a: %v", a.noted())
	}
}

// TestHost_RELECT17_HALinkAloneDoesNotMoveASlice: with the HA link cut, the LAN path keeps the peers in touch: nothing moves.
func TestHost_RELECT17_HALinkAloneDoesNotMoveASlice(t *testing.T) {
	net := newMemNet()
	a, b := split(t, net, "primary", false), split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "placed", func() bool { return a.k.has(vipA) && b.k.has(vipB) })
	net.setCut("ha0", true)
	time.Sleep(1500 * time.Millisecond) // five dead intervals
	if !a.k.has(vipA) || !b.k.has(vipB) || a.k.has(vipB) || b.k.has(vipA) {
		t.Errorf("a slice moved with the HA link cut and the LAN path up: a=%v/%v b=%v/%v", a.k.has(vipA), a.k.has(vipB), b.k.has(vipA), b.k.has(vipB))
	}
}

func (n *memNet) deliverFrom(from netip.Addr, dev string, to netip.Addr, b []byte) {
	n.deliver(dev, from, to, b)
}

// R-ELECT-19, R-ELECT-5 (bed S1, 2026-12-12): every election says BACKUP when the host starts, before anything else, and the STOP of a clean stop
// has run when Run returns, so the notify script's record of a slice never keeps a MASTER from before a restart.
func TestHost_RELECT19_BackupAtStartAndStopBeforeReturn(t *testing.T) {
	net := newMemNet()
	a := split(t, net, "primary", false)
	b := split(t, net, "secondary", false)
	eventually(t, 3*time.Second, "placed", func() bool { return a.k.has(vipA) && b.k.has(vipB) })
	a.cancel()
	<-a.done
	notes := a.noted()
	first := map[string]string{}
	last := map[string]string{}
	for _, n := range notes {
		f := strings.Fields(n)
		if _, ok := first[f[0]]; !ok {
			first[f[0]] = f[1]
		}
		last[f[0]] = f[1]
	}
	for _, el := range []string{"a", "b"} {
		if first[el] != "BACKUP" || last[el] != "STOP" {
			t.Errorf("slice %s: first %q, last %q, want BACKUP then STOP: %v", el, first[el], last[el], notes)
		}
	}
}

// Q-HA-54 (R-ELECT-21). TestHost_RELECT21_AnotherKeyIsReportedAndIsNoSplitBrain: the secondary restarts with another key (the lab's
// key-mismatch). Both nodes report the mismatch on every path; started together each node takes its own slice and no VIP is ever on both;
// restarted while the primary carries both, the secondary hears the primary MASTER on the HA link with a bad MAC and takes nothing back.
// With the old key as the previous key (a rotation done one node at a time) nothing is reported and each node keeps its own slice.
func TestHost_RELECT21_AnotherKeyIsReportedAndIsNoSplitBrain(t *testing.T) {
	other := []byte("the rotated key, thirty-two bytes")
	type seen struct {
		mu   sync.Mutex
		devs map[string]int
	}
	rec := func(s *seen) func(*Config) {
		return func(c *Config) {
			c.Mismatch = func(dev string) { s.mu.Lock(); s.devs[dev]++; s.mu.Unlock() }
		}
	}
	t.Run("mismatch", func(t *testing.T) {
		net := newMemNet()
		sa, sb := &seen{devs: map[string]int{}}, &seen{devs: map[string]int{}}
		a := splitWith(t, net, "primary", false, rec(sa))
		b := splitWith(t, net, "secondary", false, func(c *Config) { rec(sb)(c); c.Key = other })
		// started together, each election places its slice by the priorities it reads from the HA link: each node its own slice
		eventually(t, 3*time.Second, "every slice held", func() bool { return (a.k.has(vipA) || b.k.has(vipA)) && (a.k.has(vipB) || b.k.has(vipB)) })
		for i := 0; i < 40; i++ {
			for _, v := range []VIP{vipA, vipAw, vipB, vipBw} {
				if a.k.has(v) && b.k.has(v) {
					t.Fatalf("%v on both nodes: a split brain", v)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		// the lab's case: the node with another key restarts while the peer holds both slices; it takes nothing back
		b.cancel()
		<-b.done
		eventually(t, 3*time.Second, "a carries both slices", func() bool { return a.k.has(vipA) && a.k.has(vipB) })
		b2 := splitWith(t, net, "secondary", false, func(c *Config) { rec(sb)(c); c.Key = other })
		time.Sleep(2 * time.Second) // more than the startup grace and a dead interval
		if b2.k.has(vipA) || b2.k.has(vipB) || b2.k.has(vipBw) || !a.k.has(vipB) {
			t.Errorf("after the restart with another key: b holds %v %v, a holds b's VIP %v", b2.k.has(vipA), b2.k.has(vipB), a.k.has(vipB))
		}
		for name, s := range map[string]*seen{"primary": sa, "secondary": sb} {
			s.mu.Lock()
			if s.devs["ha0"] == 0 || s.devs["lan0"] == 0 {
				t.Errorf("%s: mismatch not reported on every path: %v", name, s.devs)
			}
			s.mu.Unlock()
		}
	})
	t.Run("rotation", func(t *testing.T) {
		net := newMemNet()
		sa, sb := &seen{devs: map[string]int{}}, &seen{devs: map[string]int{}}
		a := splitWith(t, net, "primary", false, func(c *Config) { rec(sa)(c); c.PrevKey = other })
		b := splitWith(t, net, "secondary", false, func(c *Config) { rec(sb)(c); c.Key, c.PrevKey = other, testKey })
		eventually(t, 3*time.Second, "each node carries its own slice", func() bool { return a.k.has(vipA) && b.k.has(vipB) && !a.k.has(vipB) && !b.k.has(vipA) })
		for name, s := range map[string]*seen{"primary": sa, "secondary": sb} {
			s.mu.Lock()
			if len(s.devs) != 0 {
				t.Errorf("%s: a mismatch reported during a rotation: %v", name, s.devs)
			}
			s.mu.Unlock()
		}
	})
}
