// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

var key = []byte("0123456789abcdef0123456789abcdef")

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func mk(c *clock, node string, boot uint64) *Path {
	return NewPath(Config{Key: key, Node: node, Pair: "51", Iface: "eth1", Now: c.Now, Boot: boot})
}

func TestFrame_QHA9_RoundTripAndMAC(t *testing.T) {
	f := Frame{Kind: KindHeartbeat, Node: "a", Pair: "51", Iface: "eth1", Boot: 7, Seq: 3, TS: 100}
	b := Encode(key, f)
	got, err := Decode(key, b)
	if err != nil || got.Seq != 3 || got.Node != "a" {
		t.Fatalf("decode: %v %+v", err, got)
	}
	for name, tc := range map[string]struct {
		key []byte
		b   []byte
	}{
		"wrong key":    {[]byte("another key another key another k"), b},
		"tampered seq": {key, []byte(strings.Replace(string(b), `"seq":3`, `"seq":4`, 1))},
		"garbage":      {key, []byte("nope")},
		"unsigned":     {key, []byte(strings.Replace(string(b), got.Sig, "", 1))},
	} {
		if _, err := Decode(tc.key, tc.b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHandle_RSW24_UnsignedNeverDiscovers(t *testing.T) {
	c := newClock()
	p := mk(c, "a", 1)
	bad := Encode([]byte("some other key some other key 12"), Frame{Kind: KindHello, Node: "b", Pair: "51", Iface: "eth1", Boot: 1, Seq: 1, TS: c.Now().Unix()})
	if ok, _ := p.Handle(bad, "fe80::2"); ok {
		t.Fatal("accepted")
	}
	v := p.Verdict()
	if v.PeerLL != "" || v.Drops != 1 || v.Up {
		t.Fatalf("%+v", v)
	}
}

func TestHandle_QHA9_Replay(t *testing.T) {
	c := newClock()
	p := mk(c, "a", 1)
	peer := mk(c, "b", 5)
	h1, h2 := peer.Heartbeat(), peer.Heartbeat()
	for _, tc := range []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"first", h1, true}, {"second", h2, true}, {"replay of first", h1, false}, {"replay of second", h2, false},
	} {
		if ok, _ := p.Handle(tc.b, "fe80::2"); ok != tc.ok {
			t.Errorf("%s: ok=%v", tc.name, ok)
		}
	}
	// A restarted peer (new boot, newer timestamp) is accepted at seq 1.
	c.add(2 * time.Second)
	if ok, _ := p.Handle(mk(c, "b", 6).Heartbeat(), "fe80::2"); !ok {
		t.Error("new boot refused")
	}
	// A captured frame of the old boot cannot reset the counter.
	if ok, _ := p.Handle(Encode(key, Frame{Kind: KindHeartbeat, Node: "b", Pair: "51", Iface: "eth1", Boot: 9, Seq: 1, TS: c.Now().Unix() - 5}), "fe80::2"); ok {
		t.Error("old-timestamp new boot accepted")
	}
	// Stale timestamp.
	if ok, _ := p.Handle(Encode(key, Frame{Kind: KindHeartbeat, Node: "b", Pair: "51", Iface: "eth1", Boot: 6, Seq: 99, TS: c.Now().Unix() - 60}), "fe80::2"); ok {
		t.Error("stale accepted")
	}
}

func TestVerdict_RSW24_Transitions(t *testing.T) {
	c := newClock()
	p, peer := mk(c, "a", 1), mk(c, "b", 2)
	if p.Verdict().Up {
		t.Fatal("up before any heartbeat")
	}
	p.Handle(peer.Heartbeat(), "fe80::2")
	if v := p.Verdict(); !v.Up || v.PeerLL != "fe80::2" || v.Seq != 1 {
		t.Fatalf("%+v", v)
	}
	c.add(3 * time.Second)
	if !p.Verdict().Up {
		t.Fatal("down at exactly the timeout")
	}
	c.add(time.Millisecond)
	if v := p.Verdict(); v.Up || v.Reason == "" {
		t.Fatalf("%+v", v)
	}
	p.Handle(peer.Heartbeat(), "fe80::2")
	if !p.Verdict().Up {
		t.Fatal("no recovery")
	}
}

// pipe is an in-process Transport pair.
type pipe struct {
	in   chan datagram
	peer *pipe
	addr string
}

func newPipes() (*pipe, *pipe) {
	a := &pipe{in: make(chan datagram, 16), addr: "fe80::1"}
	b := &pipe{in: make(chan datagram, 16), addr: "fe80::2"}
	a.peer, b.peer = b, a
	return a, b
}
func (p *pipe) Send(to string, b []byte) error {
	if to != "" && to != p.peer.addr {
		return nil
	}
	p.peer.in <- datagram{b, p.addr}
	return nil
}
func (p *pipe) Recv(d time.Duration) ([]byte, string, error) {
	select {
	case m := <-p.in:
		return m.b, m.from, nil
	default:
		return nil, "", ErrTimeout
	}
}
func (p *pipe) Close() error { return nil }

func TestDiscovery_QHA9_HelloThenHeartbeats(t *testing.T) {
	c := newClock()
	pa, pb := mk(c, "a", 1), mk(c, "b", 2)
	ta, tb := newPipes()
	_ = pa.Step(ta) // hello to the group
	if err := pb.Pump(tb, 0); err != nil {
		t.Fatal(err)
	} // b learns a, answers with a heartbeat
	if err := pa.Pump(ta, 0); err != nil {
		t.Fatal(err)
	}
	if v := pa.Verdict(); !v.Up || v.PeerLL != "fe80::2" {
		t.Fatalf("a: %+v", v)
	}
	_ = pa.Step(ta) // a now knows b: heartbeat
	_ = pb.Pump(tb, 0)
	if v := pb.Verdict(); !v.Up || v.PeerLL != "fe80::1" {
		t.Fatalf("b: %+v", v)
	}
}

func TestLinkLocalFrom_QHA9_Tentative(t *testing.T) {
	const f = "fe800000000000000000000000000001 02 40 20 80 eth1\n" +
		"fe800000000000000000000000000002 03 40 20 00 eth2\n" +
		"fe800000000000000000000000000003 04 40 20 40 eth3\n"
	for _, tc := range []struct {
		ifn       string
		addr      string
		ok, found bool
	}{
		{"eth1", "fe80::1", true, true}, {"eth2", "fe80::2", true, true}, {"eth3", "fe80::3", false, true}, {"eth9", "", false, false},
	} {
		a, ok, found := linkLocalFrom(f, tc.ifn, "")
		if a != tc.addr || ok != tc.ok || found != tc.found {
			t.Errorf("%s: %q %v %v", tc.ifn, a, ok, found)
		}
	}
}

// TestLinkLocal_RELECT21_Report147_TheFixedAddressWhateverTheOrder: an interface that kept a generated address beside its fixed one; the kernel lists them in hash order.
func TestLinkLocal_RELECT21_Report147_TheFixedAddressWhateverTheOrder(t *testing.T) {
	gen := "fe80000000000000be2411fffe000001 04 40 20 80     ha0\n"
	fixed := "fe800000000000000000000000000001 04 40 20 80     ha0\n"
	for _, f := range []string{gen + fixed, fixed + gen} {
		if a, ok, found := linkLocalFrom(f, "ha0", "fe80::1"); a != "fe80::1" || !ok || !found {
			t.Errorf("%q %v %v from\n%s", a, ok, found, f)
		}
	}
	if a, _, found := linkLocalFrom(gen, "ha0", "fe80::1"); found {
		t.Errorf("took %s in place of the fixed address: the peer would never hear this node", a)
	}
}

// The real-socket test: the test binary re-executes itself under `unshare -rn` (an empty network namespace); inside, a veth pair is created
// with ip(8) and two paths talk over it. Skips when unshare, ip or unprivileged namespaces are unavailable.
func TestSockets_QHA9_VethPair(t *testing.T) {
	if os.Getenv("LL_NETNS_CHILD") == "1" {
		runVeth(t)
		return
	}
	for _, tool := range []string{"unshare", "ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	if err := exec.Command("unshare", "-rn", "true").Run(); err != nil {
		t.Skip("unprivileged user+net namespaces unavailable: " + err.Error())
	}
	cmd := exec.Command("unshare", "-rn", os.Args[0], "-test.run=^TestSockets_QHA9_VethPair$", "-test.v")
	cmd.Env = append(os.Environ(), "LL_NETNS_CHILD=1")
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "SKIP-NS") {
		t.Skip(string(out))
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func runVeth(t *testing.T) {
	for _, a := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", "va", "type", "veth", "peer", "name", "vb"},
		{"link", "set", "va", "up"}, {"link", "set", "vb", "up"},
	} {
		if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
			t.Skip("SKIP-NS ip " + strings.Join(a, " ") + ": " + string(out))
		}
	}
	// Same namespace: both ends see each other's multicast only via the veth; the pair name is the shared zone name, so use one path per end
	// with distinct interface names and a matching Iface in the frame by configuring each side's Iface to the other's name is not needed:
	// the Iface field is checked against the receiver's, so both use "va"/"vb" mapped to one logical name through Config.Iface.
	ta, err := OpenSock("va", 17946, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ta.Close()
	tb, err := OpenSock("vb", 17946, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tb.Close()
	pa := NewPath(Config{Key: key, Node: "a", Pair: "51", Iface: "ha", Boot: 1, Interval: 100 * time.Millisecond})
	pb := NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha", Boot: 2, Interval: 100 * time.Millisecond})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = pa.Step(ta)
		_ = pb.Step(tb)
		_ = pa.Pump(ta, 50*time.Millisecond)
		_ = pb.Pump(tb, 50*time.Millisecond)
		if pa.Verdict().Up && pb.Verdict().Up {
			return
		}
	}
	t.Fatalf("a=%+v b=%+v", pa.Verdict(), pb.Verdict())
}

// Q-HA-10: the hello advertises the pair key, a heartbeat does not; the key is part of the signature.
func TestHello_QHA10_AdvertisesPairKeyUnderTheMAC(t *testing.T) {
	cfg := Config{Key: key, Node: "a", Pair: "51", Iface: "ha0", Boot: 1, Pub: "PUBKEY-A", Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	p := NewPath(cfg)
	h, err := Decode(key, p.Hello())
	if err != nil || h.Pub != "PUBKEY-A" {
		t.Fatalf("hello %+v %v", h, err)
	}
	if hb, err := Decode(key, p.Heartbeat()); err != nil || hb.Pub != "" {
		t.Fatalf("a heartbeat carries no key: %+v %v", hb, err)
	}
	forged := bytes.Replace(p.Hello(), []byte("PUBKEY-A"), []byte("PUBKEY-X"), 1)
	if _, err := Decode(key, forged); err == nil {
		t.Error("a swapped key must break the MAC")
	}
}

// Q-HA-10: unpinned, the heartbeat works with the sync key but no key-bearing state is allowed; pinned, only the pinned key is accepted and a change is
// rejected, counted and reported.
func TestPath_QHA10_PinGatesKeyBearingState(t *testing.T) {
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	peer := func(pub string) []byte {
		return NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: 2, Pub: pub, Now: now}).Hello()
	}
	mk := func(pin string, cb func(a, b string)) *Path {
		return NewPath(Config{Key: key, Node: "a", Pair: "51", Iface: "ha0", Boot: 1, Pin: pin, OnMismatch: cb, Now: now})
	}
	// unpinned: the hello is accepted and heartbeats go, the gate stays shut
	p := mk("", nil)
	if ok, _ := p.Handle(peer("KEY-B"), "fe80::2"); !ok || p.PeerKey() != "KEY-B" || p.PinState() != "unpinned" || p.KeyBearingAllowed() {
		t.Fatalf("unpinned: key %q state %s gate %v", p.PeerKey(), p.PinState(), p.KeyBearingAllowed())
	}
	// pinned and matching
	p = mk("KEY-B", nil)
	if ok, _ := p.Handle(peer("KEY-B"), "fe80::2"); !ok || p.PinState() != "pinned" || !p.KeyBearingAllowed() {
		t.Fatalf("pinned: state %s", p.PinState())
	}
	// pinned and changed (or missing): rejected, not remembered, reported
	for _, seen := range []string{"KEY-EVIL", ""} {
		var gotPin, gotSeen string
		p = mk("KEY-B", func(a, b string) { gotPin, gotSeen = a, b })
		if ok, _ := p.Handle(peer(seen), "fe80::66"); ok || p.Verdict().PeerLL != "" || p.KeyBearingAllowed() {
			t.Fatalf("seen %q: accepted", seen)
		}
		if gotPin != "KEY-B" || gotSeen != seen || p.Verdict().Drops != 1 {
			t.Errorf("seen %q: callback %q %q, drops %d", seen, gotPin, gotSeen, p.Verdict().Drops)
		}
	}
}

// Q-HA-10: a pinned path whose peer now advertises another key is down, though its signed heartbeats still verify; the right key brings it back.
func TestPath_QHA10_MismatchPathIsNotUp(t *testing.T) {
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	mkPeer := func(pub string, boot uint64) *Path {
		return NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: boot, Pub: pub, Now: now})
	}
	p := NewPath(Config{Key: key, Node: "a", Pair: "51", Iface: "ha0", Boot: 1, Pin: "KEY-B", Timeout: time.Minute, Now: now})
	good := mkPeer("KEY-B", 2)
	p.Handle(good.Hello(), "fe80::2")
	p.Handle(good.Heartbeat(), "fe80::2")
	if !p.Verdict().Up {
		t.Fatalf("matching key: %+v", p.Verdict())
	}
	evil := mkPeer("KEY-EVIL", 3)
	p.Handle(evil.Hello(), "fe80::2")
	p.Handle(evil.Heartbeat(), "fe80::2")
	if v := p.Verdict(); v.Up || !strings.Contains(v.Reason, "pin") {
		t.Fatalf("mismatching key must be down: %+v", v)
	}
	if p.PinState() != "mismatch" || p.KeyBearingAllowed() {
		t.Fatalf("mismatch: state %s (run 100: it said pinned from the old key)", p.PinState())
	}
	back := mkPeer("KEY-B", 4)
	p.Handle(back.Hello(), "fe80::2")
	p.Handle(back.Heartbeat(), "fe80::2")
	if !p.Verdict().Up {
		t.Fatalf("restored: %+v", p.Verdict())
	}
}

// Run 100 (L2, L3, L6): a restarted peer learns our key only from a hello, and a node that knows its peer sent heartbeats only: the restarted node stayed
// `silent` for good. A known peer whose key is unknown (or every few ticks) now gets a unicast hello too.
func TestPath_QHA10_RestartedPeerRelearnsTheKey(t *testing.T) {
	c := newClock()
	a := NewPath(Config{Key: key, Node: "a", Pair: "51", Iface: "ha0", Boot: 1, Pub: "KEY-A", Pin: "KEY-B", Now: c.Now})
	b := NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: 2, Pub: "KEY-B", Pin: "KEY-A", Now: c.Now})
	ta, tb := newPipes()
	tick := func(x, y *Path, tx, ty *pipe) {
		c.add(time.Second)
		_ = x.Step(tx)
		_ = y.Step(ty)
		for i := 0; i < 6; i++ {
			_ = x.Pump(tx, 0)
			_ = y.Pump(ty, 0)
		}
	}
	for i := 0; i < 3; i++ {
		tick(a, b, ta, tb)
	}
	if a.PinState() != "pinned" || b.PinState() != "pinned" {
		t.Fatalf("before the restart: a %s b %s", a.PinState(), b.PinState())
	}
	b = NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: 9, Pub: "KEY-B", Pin: "KEY-A", Now: c.Now}) // b restarts
	for i := 0; i < 8; i++ {
		tick(a, b, ta, tb)
	}
	if b.PinState() != "pinned" || !b.Verdict().Up || a.PinState() != "pinned" {
		t.Fatalf("after b restarted: b %s up %v, a %s", b.PinState(), b.Verdict().Up, a.PinState())
	}
}

// TestHandle_RELECT7_ElectFrameLeavesTheHeartbeatAlone: keepalive-dmzd's advert has its own boot and sequence per election. A heartbeat path that
// took one into its replay memory would drop the peer's next heartbeat as a replay; it ignores it instead (not a drop, not a sighting).
func TestHandle_RELECT7_ElectFrameLeavesTheHeartbeatAlone(t *testing.T) {
	c := newClock()
	p := mk(c, "a", 1)
	peer := mk(c, "b", 5)
	if ok, _ := p.Handle(peer.Heartbeat(), "fe80::2"); !ok {
		t.Fatal("first heartbeat refused")
	}
	el := Encode(key, Frame{Kind: KindElect, Node: "b", Pair: "51", Iface: "eth1", Boot: 5, Seq: 1_000_000, TS: c.Now().Unix(), El: "a", St: 2, Pri: 150, EEp: 7})
	if ok, _ := p.Handle(el, "fe80::2"); ok {
		t.Error("an election frame was taken as a heartbeat")
	}
	if ok, _ := p.Handle(peer.Heartbeat(), "fe80::2"); !ok {
		t.Error("the heartbeat after an election frame was dropped: the election frame touched the replay memory")
	}
	f, err := Decode(key, el)
	if err != nil || f.El != "a" || f.Pri != 150 || f.EEp != 7 {
		t.Errorf("election frame round trip: %+v %v", f, err)
	}
	hb := peer.Heartbeat()
	if bytes.Contains(hb, []byte(`"el"`)) || bytes.Contains(hb, []byte(`"hears"`)) {
		t.Errorf("a heartbeat carries election fields: %s", hb)
	}
}
