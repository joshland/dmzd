// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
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
		a, ok, found := linkLocalFrom(f, tc.ifn)
		if a != tc.addr || ok != tc.ok || found != tc.found {
			t.Errorf("%s: %q %v %v", tc.ifn, a, ok, found)
		}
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
