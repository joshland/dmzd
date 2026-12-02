// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

var testKey = bytes.Repeat([]byte("k"), 32)

// fakeServer is a Server on a fake clock: wall is the epoch time in seconds of the frames, mono the grant table's clock.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) mono() time.Duration     { return c.t.Sub(time.Unix(1_800_000_000, 0)) }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTest(t *testing.T, statePath string) (*Server, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	s, err := NewServer("10", "wit", testKey, statePath, lease.DefaultL, lease.DefaultG)
	if err != nil {
		t.Fatal(err)
	}
	s.Now, s.Mono, s.Logf = clk.now, clk.mono, nil
	return s, clk
}

type reqs struct {
	key  []byte
	node string
	pair string
	boot uint64
	seq  uint64
	clk  *fakeClock
}

func (r *reqs) req(op string, epoch uint64) []byte {
	r.seq++
	return Encode(r.key, Frame{Kind: KindReq, Op: op, Node: r.node, Pair: r.pair, Boot: r.boot, Seq: r.seq, TS: r.clk.now().Unix(), Epoch: epoch})
}

func ask(t *testing.T, s *Server, b []byte) Frame {
	t.Helper()
	out, ok := s.Handle(b)
	if !ok {
		t.Fatal("the witness dropped a valid request")
	}
	f, err := Decode(testKey, out)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFrame_RSW29_RoundTripAndMAC(t *testing.T) {
	f := Frame{Kind: KindReq, Op: lease.OpAcquire, Node: "sa-a", Pair: "10", Boot: 7, Seq: 1, TS: 1_800_000_000}
	b := Encode(testKey, f)
	got, err := Decode(testKey, b)
	if err != nil || got.Node != "sa-a" || got.Op != lease.OpAcquire {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	cases := []struct {
		name string
		b    []byte
		key  []byte
		want string
	}{
		{"wrong key", b, bytes.Repeat([]byte("x"), 32), "bad signature"},
		{"tampered op", []byte(strings.Replace(string(b), `"acquire"`, `"release"`, 1)), testKey, "bad signature"},
		{"tampered epoch", []byte(strings.Replace(string(b), `"epoch":0`, `"epoch":9`, 1)), testKey, "bad signature"},
		{"malformed", []byte("{"), testKey, "malformed"},
		{"oversized", bytes.Repeat([]byte("a"), MaxFrame+1), testKey, "oversized"},
		{"other version", []byte(strings.Replace(string(b), `"v":1`, `"v":2`, 1)), testKey, "unsupported version"},
		{"unknown kind", Encode(testKey, Frame{Kind: "hb", Node: "a", Pair: "10"}), testKey, "unknown kind"},
	}
	for _, c := range cases {
		if _, err := Decode(c.key, c.b); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want error ~ %q", c.name, err, c.want)
		}
	}
}

func TestFrame_RSW29_NotALinkLocalFrame(t *testing.T) {
	// domain separation: the same fields signed as an "LL1" heartbeat do not verify as a witness frame
	f := Frame{V: Version, Kind: KindReq, Op: lease.OpAcquire, Node: "a", Pair: "10", Boot: 1, Seq: 1, TS: 1_800_000_000}
	g := f
	g.Sig = ""
	body, _ := jsonBody(g)
	f.Sig = ha.SignFrame(testKey, "LL1", "/ll/10/"+"eth0", body, f.TS)
	b, _ := jsonBody(f)
	if _, err := Decode(testKey, b); err == nil {
		t.Error("a frame signed for the link-local method must not verify as a witness frame")
	}
}

func TestServer_RSW29_GrantsOneHolderAtATimeAndAdvancesTheEpoch(t *testing.T) {
	s, clk := newTest(t, "")
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	b := &reqs{key: testKey, node: "sa-b", pair: "10", boot: 2, clk: clk}
	steps := []struct {
		name  string
		who   *reqs
		op    string
		epoch uint64
		adv   time.Duration
		kind  string
		hold  string
		ep    uint64
	}{
		{"a acquires", a, lease.OpAcquire, 0, 0, lease.KindGrant, "sa-a", 1},
		{"a renews", a, lease.OpRenew, 1, 200 * time.Millisecond, lease.KindGrant, "sa-a", 1},
		{"b is refused while a's promise runs", b, lease.OpAcquire, 0, 300 * time.Millisecond, lease.KindRefuse, "sa-a", 1},
		{"b probes: info", b, lease.OpProbe, 0, 100 * time.Millisecond, lease.KindInfo, "sa-a", 1},
		{"a goes silent; b is granted after L+G with epoch 2", b, lease.OpAcquire, 0, 1500 * time.Millisecond, lease.KindGrant, "sa-b", 2},
		{"a's stale epoch is refused", a, lease.OpRenew, 1, 100 * time.Millisecond, lease.KindRefuse, "sa-b", 2},
	}
	for _, c := range steps {
		clk.advance(c.adv)
		f := ask(t, s, c.who.req(c.op, c.epoch))
		if f.Kind != c.kind || f.Holder != c.hold || f.Epoch != c.ep {
			t.Errorf("%s: got %s holder=%q epoch=%d (%s), want %s %q %d", c.name, f.Kind, f.Holder, f.Epoch, f.Reason, c.kind, c.hold, c.ep)
		}
		if f.RSeq != c.who.seq || f.RBoot != c.who.boot || f.Node != c.who.node || f.L() != lease.DefaultL {
			t.Errorf("%s: the answer must echo boot and seq and name the requester: %+v", c.name, f)
		}
	}
}

func jsonBody(f Frame) ([]byte, error) { return json.Marshal(f) }

func (f Frame) L() time.Duration { return time.Duration(f.LMS) * time.Millisecond }

func TestServer_RSW29_DropsForgedReplayedAndForeignRequests(t *testing.T) {
	s, clk := newTest(t, "")
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	first := a.req(lease.OpAcquire, 0)
	ask(t, s, first)
	old := Frame{Kind: KindReq, Op: lease.OpAcquire, Node: "sa-a", Pair: "10", Boot: 1, Seq: 0, TS: clk.now().Unix()}

	cases := []struct {
		name string
		b    []byte
	}{
		{"replay of the same datagram", first},
		{"older seq of the same boot", Encode(testKey, old)},
		{"foreign pair", (&reqs{key: testKey, node: "x", pair: "11", boot: 5, clk: clk}).req(lease.OpAcquire, 0)},
		{"wrong key", (&reqs{key: bytes.Repeat([]byte("z"), 32), node: "x", pair: "10", boot: 5, clk: clk}).req(lease.OpAcquire, 0)},
		{"empty node", (&reqs{key: testKey, node: "", pair: "10", boot: 5, clk: clk}).req(lease.OpAcquire, 0)},
		{"long node", (&reqs{key: testKey, node: strings.Repeat("n", MaxNode+1), pair: "10", boot: 5, clk: clk}).req(lease.OpAcquire, 0)},
		{"an answer sent as a request", Encode(testKey, Frame{Kind: lease.KindGrant, Node: "sa-a", Pair: "10", Boot: 9, Seq: 1, TS: clk.now().Unix()})},
		{"garbage", []byte("hello")},
	}
	before := s.Stats().Dropped
	for _, c := range cases {
		if out, ok := s.Handle(c.b); ok || out != nil {
			t.Errorf("%s: the witness answered a datagram it must drop", c.name)
		}
	}
	if got := s.Stats().Dropped - before; int(got) != len(cases) {
		t.Errorf("dropped %d, want %d", got, len(cases))
	}
	// timestamp window, both sides
	for _, d := range []time.Duration{-11 * time.Second, 11 * time.Second} {
		r := &reqs{key: testKey, node: "t", pair: "10", boot: 3, clk: &fakeClock{t: clk.now().Add(d)}}
		if _, ok := s.Handle(r.req(lease.OpProbe, 0)); ok {
			t.Errorf("a request %v off the witness clock must be dropped", d)
		}
	}
	// a new boot is accepted only with a newer timestamp
	clk.advance(2 * time.Second)
	if _, ok := s.Handle(Encode(testKey, Frame{Kind: KindReq, Op: lease.OpProbe, Node: "sa-a", Pair: "10", Boot: 2, Seq: 1, TS: clk.now().Unix() - 5})); ok {
		t.Error("a new boot with an older timestamp than the last request is a replay of a captured frame")
	}
	if _, ok := s.Handle(Encode(testKey, Frame{Kind: KindReq, Op: lease.OpProbe, Node: "sa-a", Pair: "10", Boot: 2, Seq: 1, TS: clk.now().Unix()})); !ok {
		t.Error("a restarted node (new boot, newer timestamp) must be served")
	}
}

func TestServer_RSW29_BoundedReplayTable(t *testing.T) {
	s, clk := newTest(t, "")
	for i := 0; i < maxNodes+3; i++ {
		r := &reqs{key: testKey, node: "n" + string(rune('a'+i)), pair: "10", boot: 1, clk: clk}
		_, ok := s.Handle(r.req(lease.OpProbe, 0))
		if ok != (i < maxNodes) {
			t.Errorf("node %d: served=%v, want %v", i, ok, i < maxNodes)
		}
	}
}

func TestServer_RSW29_RestartKeepsTheEpochOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, clk := newTest(t, path)
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	b := &reqs{key: testKey, node: "sa-b", pair: "10", boot: 1, clk: clk}
	ask(t, s, a.req(lease.OpAcquire, 0))
	clk.advance(2 * time.Second)
	if f := ask(t, s, b.req(lease.OpAcquire, 0)); f.Epoch != 2 {
		t.Fatalf("epoch %d, want 2", f.Epoch)
	}
	// the witness restarts: the epoch stays 2 and sa-b is still the holder; sa-a is refused with the stale epoch
	s2, clk2 := newTest(t, path)
	a2 := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 9, clk: clk2}
	if f := ask(t, s2, a2.req(lease.OpRenew, 1)); f.Kind != lease.KindRefuse || f.Epoch != 2 || f.Holder != "sa-b" {
		t.Errorf("after a restart a stale node must still be refused: %+v", f)
	}
	b2 := &reqs{key: testKey, node: "sa-b", pair: "10", boot: 9, clk: clk2}
	if f := ask(t, s2, b2.req(lease.OpRenew, 2)); f.Kind != lease.KindGrant {
		t.Errorf("the holder renews after a restart: %+v", f)
	}
	// a state file of another pair is refused
	if _, err := NewServer("11", "wit", testKey, path, lease.DefaultL, lease.DefaultG); err == nil {
		t.Error("a state file of pair 10 must not be served as pair 11")
	}
	if _, err := NewServer("", "wit", testKey, "", lease.DefaultL, lease.DefaultG); err == nil {
		t.Error("a witness with no pair must be refused (Q-LEASE-5)")
	}
	if _, err := NewServer("10", "wit", []byte("short"), "", lease.DefaultL, lease.DefaultG); err == nil {
		t.Error("a short key must be refused")
	}
}

// the real socket, on loopback: server and client talk, a lease moves between two clients, and an answer for another request is ignored.
func TestClient_RSW29_OverUDPLoopback(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP: " + err.Error())
	}
	s, err := NewServer("10", "wit", testKey, "", 300*time.Millisecond, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	s.Logf = nil
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	ca := NewClient(pc.LocalAddr().String(), testKey, "sa-a", "10")
	cb := NewClient(pc.LocalAddr().String(), testKey, "sa-b", "10")
	r, err := ca.Request(lease.OpAcquire, 0)
	if err != nil || r.Kind != lease.KindGrant || r.Epoch != 1 || r.L != 300*time.Millisecond || r.TSend > r.TRecv {
		t.Fatalf("a acquires: %+v %v", r, err)
	}
	if r, err := cb.Request(lease.OpAcquire, 0); err != nil || r.Kind != lease.KindRefuse || r.Holder != "sa-a" || r.Left <= 0 {
		t.Fatalf("b must be refused with the time left: %+v %v", r, err)
	}
	time.Sleep(450 * time.Millisecond) // L+G
	if r, err := cb.Request(lease.OpAcquire, 0); err != nil || r.Kind != lease.KindGrant || r.Epoch != 2 {
		t.Fatalf("b after L+G: %+v %v", r, err)
	}
	if r, err := ca.Request(lease.OpRenew, 1); err != nil || r.Kind != lease.KindRefuse {
		t.Fatalf("a with a stale epoch: %+v %v", r, err)
	}
	// a client with the wrong key never gets an answer
	bad := NewClient(pc.LocalAddr().String(), bytes.Repeat([]byte("q"), 32), "sa-a", "10")
	bad.Timeout = 100 * time.Millisecond
	if _, err := bad.Request(lease.OpProbe, 0); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a forged request must get no answer, got %v", err)
	}
}

func TestClient_RSW29_NoServerIsNoAnswer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	addr := pc.LocalAddr().String()
	pc.Close() // nothing listens: the witness is down
	c := NewClient(addr, testKey, "sa-a", "10")
	c.Timeout = 80 * time.Millisecond
	if _, err := c.Request(lease.OpRenew, 1); err == nil {
		t.Fatal("a witness that is down must be an error")
	}
}
