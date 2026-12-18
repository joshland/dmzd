// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

func newCfg(t *testing.T, c Config) (*Server, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	if c.Pair == "" {
		c.Pair = "10"
	}
	if c.Name == "" {
		c.Name = "wit"
	}
	if len(c.Keys) == 0 {
		c.Keys = [][]byte{testKey}
	}
	if c.L == 0 {
		c.L, c.G = lease.DefaultL, lease.DefaultG
	}
	s, err := NewServerConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	s.Now, s.Mono, s.Logf = clk.now, clk.mono, nil
	return s, clk
}

func answerOf(t *testing.T, s *Server, r *reqs, op string, epoch uint64) Frame {
	t.Helper()
	return ask(t, s, r.req(op, epoch))
}

func TestServer_RSW29_StartupModeInEveryAnswer(t *testing.T) {
	s, clk := newCfg(t, Config{Startup: lease.Startup{S: 30 * time.Second, X: 2}})
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	f := answerOf(t, s, a, lease.OpProbe, 0)
	if f.Mode != lease.ModeStartup || f.Start != 30000 || f.Kind != lease.KindInfo {
		t.Fatalf("first probe: %+v", f)
	}
	clk.advance(10 * time.Second)
	f = answerOf(t, s, a, lease.OpAcquire, 0)
	if f.Kind != lease.KindRefuse || f.Mode != lease.ModeStartup || !strings.HasPrefix(f.Reason, "starting, 20 s left") || f.Start != 20000 {
		t.Fatalf("acquire in startup: %+v", f)
	}
	clk.advance(21 * time.Second)
	f = answerOf(t, s, a, lease.OpAcquire, 0) // the third signed request from sa-a: confirmations are 3, S has passed
	if f.Kind != lease.KindGrant || f.Mode != lease.ModeEstablished || f.Epoch != 1 {
		t.Fatalf("after S and the confirmations: %+v", f)
	}
	if st := s.Status(); st.Mode != lease.ModeEstablished || st.Confirmations["sa-a"] != 3 || st.Holder != "sa-a" {
		t.Errorf("status: %+v", st)
	}
}

func TestServer_RSW29_FaultedOnAFailedStateWriteRecoversWhenItWritesAgain(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	s, clk := newCfg(t, Config{StatePath: filepath.Join(dir, "none", "state.json")})
	s.cfg.StatePath = filepath.Join(blocker, "state.json") // a directory that is a file: every save fails
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	f := answerOf(t, s, a, lease.OpAcquire, 0)
	if f.Kind != lease.KindRefuse || f.Mode != lease.ModeFaulted || f.Cause != lease.CauseStateWrite || f.Holder != "" || f.Epoch != 0 {
		t.Fatalf("a change that cannot be saved must be refused and not made: %+v", f)
	}
	if st := s.State(); st.Holder != "" || st.Epoch != 0 || s.Stats().SaveErrors != 1 {
		t.Errorf("state %+v, save errors %d", st, s.Stats().SaveErrors)
	}
	if f = answerOf(t, s, a, lease.OpProbe, 0); f.Mode != lease.ModeFaulted || f.Cause != lease.CauseStateWrite {
		t.Errorf("a probe says why: %+v", f)
	}
	s.cfg.StatePath = filepath.Join(dir, "ok", "state.json") // the disk is back
	f = answerOf(t, s, a, lease.OpAcquire, 0)
	if f.Kind != lease.KindGrant || f.Mode != lease.ModeEstablished || f.Epoch != 1 {
		t.Fatalf("after the write works again: %+v", f)
	}
	if got, _ := lease.LoadState(s.cfg.StatePath); got.Holder != "sa-a" || got.Epoch != 1 {
		t.Errorf("saved %+v", got)
	}
}

func TestServer_RSW29_CorruptStateFileStartsFaultedNotDead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	_ = os.WriteFile(p, []byte("{not json"), 0o600)
	s, clk := newCfg(t, Config{StatePath: p})
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	if f := answerOf(t, s, a, lease.OpProbe, 0); f.Mode != lease.ModeFaulted || f.Cause != lease.CauseStateCorrupt {
		t.Errorf("probe: %+v", f)
	}
	if f := answerOf(t, s, a, lease.OpAcquire, 0); f.Kind != lease.KindRefuse {
		t.Errorf("acquire: %+v", f)
	}
}

func TestServer_RSW29_ClockJumpFaultsAnEstablishedWitnessAndRecovers(t *testing.T) {
	s, clk := newCfg(t, Config{})
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	answerOf(t, s, a, lease.OpAcquire, 0)
	off := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, seq: 100, clk: &fakeClock{t: clk.now().Add(25 * time.Second)}}
	for i := 0; i < 3; i++ {
		clk.advance(time.Second)
		if _, ok := s.Handle(off.req(lease.OpProbe, 0)); ok {
			t.Fatal("a frame outside the window must be dropped")
		}
	}
	if m, c := s.Mode(); m != lease.ModeFaulted || c != lease.CauseClock {
		t.Fatalf("mode %s %s, want faulted clock", m, c)
	}
	clk.advance(time.Second)
	f := answerOf(t, s, a, lease.OpProbe, 0) // a frame inside the window again
	if f.Mode != lease.ModeEstablished {
		t.Errorf("after a frame passes the window: %+v", f)
	}
}

func TestServer_RSW29_PeersFileWrittenOnlyWhenAnAddressChanges(t *testing.T) {
	dir := t.TempDir()
	pp := filepath.Join(dir, "peers.json")
	s, clk := newCfg(t, Config{PeersPath: pp})
	a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
	src := netip.MustParseAddr("192.168.17.2")
	if _, ok := s.HandleFrom(a.req(lease.OpProbe, 0), src); !ok {
		t.Fatal("dropped")
	}
	fi1, err := os.Stat(pp)
	if err != nil {
		t.Fatal("the first address must be saved:", err)
	}
	if fi1.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi1.Mode().Perm())
	}
	for i := 0; i < 5; i++ {
		s.HandleFrom(a.req(lease.OpProbe, 0), netip.MustParseAddr("::ffff:192.168.17.2")) // the same address, mapped: no write
	}
	if fi2, _ := os.Stat(pp); !os.SameFile(fi1, fi2) {
		t.Error("the peers file was rewritten for an unchanged address (SD wear)")
	}
	s.HandleFrom(a.req(lease.OpProbe, 0), netip.MustParseAddr("192.168.17.3"))
	if fi3, _ := os.Stat(pp); os.SameFile(fi1, fi3) {
		t.Error("a changed address must be saved")
	}
	s2, _ := newCfg(t, Config{PeersPath: pp}) // a restart knows the nodes at once
	if got := s2.Status().Peers["sa-a"]; got != "192.168.17.3" {
		t.Errorf("after a restart: %q", got)
	}
}

// the node's side of a notice or a hello: a UDP socket on the port the witness sends to
func nodeListener(t *testing.T) (*net.UDPConn, int) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skip("no loopback UDP")
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).Port
}

func readAll(t *testing.T, c *net.UDPConn, n int) [][]byte {
	t.Helper()
	var out [][]byte
	buf := make([]byte, 2048)
	for i := 0; i < n; i++ {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		k, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("datagram %d of %d: %v", i+1, n, err)
		}
		out = append(out, append([]byte(nil), buf[:k]...))
	}
	return out
}

func TestAnnounce_RSW29_NoticeIsAFaultedNoticeWithACauseAfterTheFlush(t *testing.T) {
	cases := []struct {
		name   string
		intent *Intent
		cause  string
		back   int64
	}{
		{"a plain stop", nil, lease.CauseShutdown, 0},
		{"a planned stop with --back", &Intent{Why: "maintenance", BackMS: 1_800_000}, lease.CauseShutdownPlanned, 1_800_000},
		{"an intent that is not maintenance is a plain stop", &Intent{Why: "other"}, lease.CauseShutdown, 0},
	}
	for _, c := range cases {
		dir := t.TempDir()
		s, clk := newCfg(t, Config{StatePath: filepath.Join(dir, "state.json"), IntentPath: filepath.Join(dir, "intent.json")})
		node, port := nodeListener(t)
		s.NodePort = port
		a := &reqs{key: testKey, node: "sa-a", pair: "10", boot: 1, clk: clk}
		s.HandleFrom(a.req(lease.OpAcquire, 0), netip.MustParseAddr("127.0.0.1"))
		ans := answerOf(t, s, a, lease.OpRenew, 1)
		if c.intent != nil {
			if err := WriteIntent(s.cfg.IntentPath, *c.intent); err != nil {
				t.Fatal(err)
			}
		}
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Skip("no loopback UDP")
		}
		s.Announce(pc)
		pc.Close()
		got := readAll(t, node, noticeTries)
		last := Last{Boot: ans.Boot, Seq: ans.Seq, Seen: true}
		f, err := CheckNotice([][]byte{testKey}, "10", got[0], clk.now(), last)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if f.Kind != KindNotice || f.Mode != lease.ModeFaulted || f.Cause != c.cause || f.BackMS != c.back || f.Holder != "sa-a" || f.Epoch != 1 || f.Node != "sa-a" {
			t.Errorf("%s: %+v", c.name, f)
		}
		if st, _ := lease.LoadState(s.cfg.StatePath); st.Holder != "sa-a" || st.Epoch != 1 {
			t.Errorf("%s: the state was not flushed: %+v", c.name, st)
		}
		if _, err := os.Stat(s.cfg.IntentPath); err == nil {
			t.Errorf("%s: the intent file must be consumed", c.name)
		}
		if m, _ := s.Mode(); m != lease.ModeStopping {
			t.Errorf("%s: mode %s", c.name, m)
		}
		if a := answerOf(t, s, &reqs{key: testKey, node: "sa-b", pair: "10", boot: 1, clk: clk}, lease.OpAcquire, 0); a.Kind != lease.KindRefuse || a.Mode != lease.ModeStopping {
			t.Errorf("%s: a stopping witness grants nothing new: %+v", c.name, a)
		}
	}
}

func TestCheckNotice_RSW29_FreshnessAndReplay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	notice := func(boot, seq uint64, ts int64, key []byte, mode, cause, pair string) []byte {
		return Encode(key, Frame{Kind: KindNotice, Node: "sa-a", Wit: "w", Pair: pair, Boot: boot, Seq: seq, TS: ts, Mode: mode, Cause: cause})
	}
	hello := func(boot uint64) []byte {
		return Encode(testKey, Frame{Kind: KindHello, Node: "sa-a", Wit: "w", Pair: "10", Boot: boot, Seq: 1, TS: now.Unix(), Mode: lease.ModeStartup})
	}
	last := Last{Boot: 5, Seq: 40, Seen: true}
	other := bytes.Repeat([]byte("o"), 32)
	cases := []struct {
		name string
		b    []byte
		last Last
		want string
	}{
		{"fresh notice of the boot last heard", notice(5, 41, now.Unix(), testKey, "faulted", "shutdown", "10"), last, ""},
		{"replayed notice (seq not above the last)", notice(5, 40, now.Unix(), testKey, "faulted", "shutdown", "10"), last, "replayed"},
		{"notice of another boot", notice(6, 41, now.Unix(), testKey, "faulted", "shutdown", "10"), last, "another boot"},
		{"notice before any answer was heard", notice(5, 41, now.Unix(), testKey, "faulted", "shutdown", "10"), Last{}, "another boot"},
		{"captured notice replayed after the window", notice(5, 41, now.Unix()-11, testKey, "faulted", "shutdown", "10"), last, "window"},
		{"notice from the future", notice(5, 41, now.Unix()+11, testKey, "faulted", "shutdown", "10"), last, "window"},
		{"forged: another key", notice(5, 41, now.Unix(), other, "faulted", "shutdown", "10"), last, "bad signature"},
		{"another pair", notice(5, 41, now.Unix(), testKey, "faulted", "shutdown", "11"), last, "another pair"},
		{"a notice that is not faulted with a cause", notice(5, 41, now.Unix(), testKey, "established", "", "10"), last, "cause"},
		{"a notice signed as an answer cannot be taken for one: wrong method", Encode(testKey, Frame{Kind: lease.KindGrant, Node: "sa-a", Pair: "10", Boot: 5, Seq: 41, TS: now.Unix(), Mode: "faulted", Cause: "shutdown"}), last, "not a notice"},
		{"hello of a new boot", hello(9), last, ""},
		{"hello of the boot already seen", hello(5), last, "already seen"},
		{"hello with nothing seen yet", hello(9), Last{}, ""},
	}
	for _, c := range cases {
		_, err := CheckNotice([][]byte{testKey}, "10", c.b, now, c.last)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want error ~ %q", c.name, err, c.want)
		}
	}
	// a captured notice works at most once: after it is accepted the node's last seq is its seq
	b := notice(5, 41, now.Unix(), testKey, "faulted", "shutdown", "10")
	f, err := CheckNotice([][]byte{testKey}, "10", b, now, last)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckNotice([][]byte{testKey}, "10", b, now, Last{Boot: f.Boot, Seq: f.Seq, Seen: true}); err == nil {
		t.Error("the same notice must not work twice")
	}
	// the methods and paths are distinct: a frame signed for one family does not verify as another (a notice cannot be taken for an answer, a hello for a notice)
	for _, k := range []string{KindNotice, KindHello, KindReq, lease.KindGrant} {
		for _, other := range []string{KindNotice, KindHello, KindReq, lease.KindGrant} {
			fr := Frame{V: Version, Kind: k, Node: "n", Pair: "10", Boot: 1, Seq: 1, TS: now.Unix()}
			m, pfx := signKind(other)
			g := fr
			body, _ := json.Marshal(g)
			fr.Sig = ha.SignFrame(testKey, m, pfx+fr.Pair, body, fr.TS)
			b, _ := json.Marshal(fr)
			_, err := Decode(testKey, b)
			m1, _ := signKind(k)
			if (m1 == m) != (err == nil) {
				t.Errorf("a %s frame signed as %s: verified=%v, want %v", k, other, err == nil, m1 == m)
			}
		}
	}
}

func TestHello_RSW29_SentToTheKnownNodesAtStartInStartupMode(t *testing.T) {
	dir := t.TempDir()
	pp := filepath.Join(dir, "peers.json")
	_ = os.WriteFile(pp, []byte(`{"sa-a": "127.0.0.1"}`), 0o600)
	s, clk := newCfg(t, Config{PeersPath: pp, Startup: lease.Startup{S: 30 * time.Second, X: 2}})
	node, port := nodeListener(t)
	s.NodePort = port
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	defer pc.Close()
	s.Hello(pc)
	got := readAll(t, node, noticeTries)
	f, err := CheckNotice([][]byte{testKey}, "10", got[0], clk.now(), Last{Boot: 1, Seq: 9, Seen: true}) // the node knew another boot
	if err != nil || f.Kind != KindHello || f.Mode != lease.ModeStartup || f.Start != 30000 || f.Boot == 1 {
		t.Fatalf("hello: %+v %v", f, err)
	}
	// a witness that knows no node sends nothing
	s2, _ := newCfg(t, Config{})
	s2.NodePort = port
	s2.Hello(pc)
	_ = node.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := node.ReadFromUDP(make([]byte, 64)); err == nil {
		t.Error("a witness with no known node must send no hello")
	}
}

// TestServe_RSW29_Report145_AnswersBeforeThePeersWrite: the answer to a node's first request does not wait for the disk that takes its address, and no later request does.
func TestServe_RSW29_Report145_AnswersBeforeThePeersWrite(t *testing.T) {
	pp := filepath.Join(t.TempDir(), "peers.json")
	s, _ := newCfg(t, Config{PeersPath: pp})
	s.Now = time.Now
	hold := make(chan struct{})
	s.writeFile = func(path string, b []byte) error { <-hold; return lease.WriteFileAtomic(path, b) } // a disk that does not answer
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc) }()
	for _, n := range []string{"sa-a", "sa-b"} {
		c := NewClient(pc.LocalAddr().String(), testKey, n, "10")
		if _, err := c.Request(lease.OpProbe, 0); err != nil {
			t.Errorf("%s: no answer while the disk is slow: %v", n, err)
		}
	}
	close(hold)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(pp)
	if err != nil || !bytes.Contains(b, []byte("sa-a")) || !bytes.Contains(b, []byte("sa-b")) {
		t.Errorf("after the stop the peers file holds both nodes: %s %v", b, err)
	}
}

func TestServe_RSW29_HelloAtStartNoticeOnContextEndStateFlushed(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Pair: "10", Name: "wit", Keys: [][]byte{testKey}, L: lease.DefaultL, G: lease.DefaultG, StatePath: filepath.Join(dir, "state.json"), PeersPath: filepath.Join(dir, "peers.json"), StatusPath: filepath.Join(dir, "run", "status.json"),
		IntentPath: filepath.Join(dir, "run", "intent.json"), Startup: lease.Startup{S: time.Hour, X: 2}}
	_ = os.WriteFile(cfg.PeersPath, []byte(`{"sa-a": "127.0.0.1"}`), 0o600)
	_ = WriteIntent(cfg.IntentPath, Intent{Why: "maintenance", BackMS: 60000}) // left over from an earlier run: must not colour this stop
	s, err := NewServerConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Logf = nil
	node, port := nodeListener(t)
	s.NodePort = port
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc) }()
	hello := readAll(t, node, noticeTries)
	if f, err := CheckNotice([][]byte{testKey}, "10", hello[0], time.Now(), Last{}); err != nil || f.Kind != KindHello {
		t.Fatalf("hello at start: %+v %v", f, err)
	}
	c := NewClient(pc.LocalAddr().String(), testKey, "sa-a", "10")
	rep, err := c.Request(lease.OpProbe, 0)
	if err != nil || rep.Mode != lease.ModeStartup || rep.StartLeft <= 0 || rep.Boot == 0 {
		t.Fatalf("probe: %+v %v", rep, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	notice := readAll(t, node, noticeTries)
	f, err := CheckNotice([][]byte{testKey}, "10", notice[0], time.Now(), Last{Boot: rep.Boot, Seq: rep.Seq, Seen: true})
	if err != nil || f.Cause != lease.CauseShutdown || f.BackMS != 0 {
		t.Fatalf("notice at stop: %+v %v (a stale intent file must not make it planned)", f, err)
	}
	if b, err := os.ReadFile(cfg.StatusPath); err != nil || !bytes.Contains(b, []byte(`"mode": "stopping"`)) {
		t.Errorf("status file: %s %v", b, err)
	}
}

func TestServer_RSW29_TwoAcceptedKeysForARotation(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte("1"), 32), bytes.Repeat([]byte("2"), 32)
	s, clk := newCfg(t, Config{Keys: [][]byte{k1, k2}})
	node1, port := nodeListener(t)
	s.NodePort = port
	_ = node1
	oldNode := &reqs{key: k1, node: "sa-a", pair: "10", boot: 1, clk: clk}
	newNode := &reqs{key: k2, node: "sa-b", pair: "10", boot: 1, clk: clk}
	for _, r := range []*reqs{oldNode, newNode} {
		out, ok := s.HandleFrom(r.req(lease.OpProbe, 0), netip.MustParseAddr("127.0.0.1"))
		if !ok {
			t.Fatalf("%s: dropped", r.node)
		}
		if _, err := Decode(r.key, out); err != nil {
			t.Errorf("%s: the answer must be signed with the key the node used: %v", r.node, err)
		}
		other := k1
		if r.key[0] == '1' {
			other = k2
		}
		if _, err := Decode(other, out); err == nil {
			t.Errorf("%s: an answer verified with the other key", r.node)
		}
	}
	if _, ok := s.Handle((&reqs{key: bytes.Repeat([]byte("3"), 32), node: "x", pair: "10", boot: 1, clk: clk}).req(lease.OpProbe, 0)); ok {
		t.Error("a third key must not be accepted")
	}
	// the notice for each node is signed with the key that node last used
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	defer pc.Close()
	s.mu.Lock()
	fr := s.frames(KindNotice, lease.ModeFaulted, lease.CauseShutdown, 0, 0)
	s.mu.Unlock()
	if len(fr) != 2 {
		t.Fatalf("frames %d", len(fr))
	}
	for i, k := range [][]byte{k1, k2} { // sorted by node name: sa-a then sa-b
		if _, err := Decode(k, fr[i].buf); err != nil {
			t.Errorf("notice %d is not signed with the node's key: %v", i, err)
		}
	}
}

func TestIntent_RSW29_ReadAndWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run", "intent.json")
	if _, ok := ReadIntent(p); ok {
		t.Error("no file, no intent")
	}
	if err := WriteIntent(p, Intent{Why: "maintenance", BackMS: 90000}); err != nil {
		t.Fatal(err)
	}
	if in, ok := ReadIntent(p); !ok || in.Why != "maintenance" || in.BackMS != 90000 {
		t.Errorf("%+v %v", in, ok)
	}
	_ = os.WriteFile(p, []byte("{"), 0o600)
	if _, ok := ReadIntent(p); ok {
		t.Error("a corrupt intent is no intent")
	}
	if _, ok := ReadIntent(""); ok {
		t.Error("an empty path is no intent")
	}
}

// run 1084 (WT8): two one-shot probes of a node are two boots; a new boot is accepted only with a newer timestamp (a second), so the second probe of the same second is a
// replay and counts for nothing. Startup needs X confirmed requests from EACH node heard from: with one node's second probe dropped, the witness stayed in startup.
func TestServer_RSW29_ConfirmationsCountOnlyFreshRequestsEachNodeNeedsTwo(t *testing.T) {
	s, clk := newCfg(t, Config{Startup: lease.Startup{S: 30 * time.Second, X: 2}})
	probe := func(node string, boot uint64) (Frame, bool) {
		r := &reqs{key: testKey, node: node, pair: "10", boot: boot, clk: clk}
		out, ok := s.Handle(r.req(lease.OpProbe, 0))
		if !ok {
			return Frame{}, false
		}
		f, _ := Decode(testKey, out)
		return f, true
	}
	probe("hosta", 1)
	if _, ok := probe("hosta", 2); ok {
		t.Fatal("a second one-shot probe in the same second must be dropped as a replay")
	}
	probe("hostb", 11)
	if _, ok := probe("hostb", 12); ok {
		t.Fatal("same for hostb")
	}
	if st := s.Status(); st.Confirmations["hosta"] != 1 || st.Confirmations["hostb"] != 1 {
		t.Fatalf("a dropped request is no confirmation: %+v", st.Confirmations)
	}
	clk.advance(32 * time.Second)
	if f, _ := probe("hosta", 3); f.Mode != lease.ModeStartup {
		t.Fatalf("hostb has one confirmation: still startup, got %s", f.Mode) // the state of run 1084 when hosta checked
	}
	if f, _ := probe("hostb", 13); f.Mode != lease.ModeEstablished {
		t.Errorf("with two confirmations from each node and S passed: established, got %s", f.Mode)
	}
	clk.advance(time.Second)
	if f, _ := probe("hosta", 4); f.Mode != lease.ModeEstablished {
		t.Errorf("established is latched: %s", f.Mode)
	}
}
