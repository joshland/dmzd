// SPDX-License-Identifier: GPL-2.0-only

package ll_test

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll/llsim"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

var key = []byte("0123456789abcdef0123456789abcdef")

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

// R-SW-38, Q-HA-20: commit then reveal. The scripted peer (llsim) is an honest node unless a field says otherwise.
func TestDiscover_RSW38_CommitThenRevealFindsThePeerKey(t *testing.T) {
	now := func() time.Time { return time.Now() }
	rnd := rand.New(rand.NewSource(11))
	local := newShare(rnd)
	cfg := ll.Config{Key: key, Node: "a", Pair: "10", Iface: "ha0", Boot: 1, Pub: local.Pub, Nonce: local.Nonce, Interval: 2 * time.Millisecond, Now: now}
	remote := newShare(rnd)
	peerCfg := func() ll.Config {
		return ll.Config{Node: "fw-b", Pair: "10", Iface: "ha0", Key: key, Boot: 2, Pub: remote.Pub, Nonce: remote.Nonce, Now: now}
	}
	sim := llsim.New(peerCfg())
	got, err := ll.Discover(sim, cfg, time.Second)
	if err != nil || got.Key != remote.Pub || got.Share.Pub != remote.Pub || got.LL != "fe80::2" || got.Node != "fw-b" {
		t.Fatalf("%+v %v", got, err)
	}
	// the peer saw our commitment before our reveal, and learned our share; both sides compute the same code
	ps, ok := sim.Path.PeerShare()
	if !ok || ps.Pub != local.Pub || pairing.Code(local, got.Share) != pairing.Code(remote, ps) {
		t.Errorf("the peer did not learn our share: %+v %v", ps, ok)
	}
	// a pin in the config does not hide a new key from a re-pair
	pinned := cfg
	pinned.Pin = "KEY-OLD"
	if got, err = ll.Discover(llsim.New(peerCfg()), pinned, time.Second); err != nil || got.Key != remote.Pub {
		t.Fatalf("re-pair: %+v %v", got, err)
	}
	if _, err = ll.Discover(&silentLink{}, cfg, 20*time.Millisecond); err == nil || !strings.Contains(err.Error(), "no peer answered") {
		t.Errorf("silence: %v", err)
	}
	nokey := peerCfg()
	nokey.Pub = ""
	if _, err = ll.Discover(&llsim.Peer{Path: ll.NewPath(nokey), Old: true}, cfg, 20*time.Millisecond); err == nil || !strings.Contains(err.Error(), "no pair key") {
		t.Errorf("keyless peer: %v", err)
	}
}

func newShare(r *rand.Rand) pairing.Share {
	k, n := make([]byte, 32), make([]byte, 32)
	r.Read(k)
	r.Read(n)
	return pairing.Share{Pub: base64.StdEncoding.EncodeToString(k), Nonce: n}
}

type silentLink struct{}

func (*silentLink) Send(string, []byte) error { return nil }
func (*silentLink) Recv(time.Duration) ([]byte, string, error) {
	time.Sleep(time.Millisecond)
	return nil, "", ll.ErrTimeout
}
func (*silentLink) Close() error { return nil }

// R-SW-38, Q-HA-20: what an attacker or an old node does is refused, and the reason is in the error.
func TestDiscover_RSW38_RefusalsAndTheCommitmentBinds(t *testing.T) {
	now := func() time.Time { return time.Now() }
	rnd := rand.New(rand.NewSource(12))
	local, honest, evil := newShare(rnd), newShare(rnd), newShare(rnd)
	cfg := ll.Config{Key: key, Node: "a", Pair: "10", Iface: "ha0", Boot: 1, Pub: local.Pub, Nonce: local.Nonce, Interval: 2 * time.Millisecond, Now: now}
	pc := func(s pairing.Share, boot uint64) ll.Config {
		return ll.Config{Node: "fw-b", Pair: "10", Iface: "ha0", Key: key, Boot: boot, Pub: s.Pub, Nonce: s.Nonce, Now: now}
	}
	for _, tc := range []struct {
		name string
		peer func() *llsim.Peer
		want string // a substring of the error
	}{
		{"a key changed after the reveal is seen", func() *llsim.Peer {
			// it commits to `honest` and reveals `evil` (a key ground to match the code): the reveal does not open the commitment
			p := llsim.New(pc(honest, 2))
			p.Reveal = ll.NewPath(pc(evil, 3))
			return p
		}, "do not match its commitment"},
		{"an old node: a key in the hello and no commitment", func() *llsim.Peer {
			p := llsim.New(pc(honest, 2))
			p.Old = true
			return p
		}, "pairing protocol 1"},
		{"a node that commits and never reveals", func() *llsim.Peer {
			p := llsim.New(pc(honest, 2))
			p.Silent = true
			return p
		}, "never revealed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ll.Discover(tc.peer(), cfg, 100*time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// R-SW-38, Q-HA-20: the exchange's frames, one at a time.
func TestHandle_RSW38_RevealBeforeCommitIsRefused(t *testing.T) {
	c := newClock()
	rnd := rand.New(rand.NewSource(13))
	node, peer := newShare(rnd), newShare(rnd)
	other := newShare(rnd)
	mkp := func(name string, s pairing.Share, boot uint64) *ll.Path {
		return ll.NewPath(ll.Config{Key: key, Node: name, Pair: "51", Iface: "eth1", Now: c.Now, Boot: boot, Pub: s.Pub, Nonce: s.Nonce})
	}
	recv := func() *ll.Path { return mkp("a", node, 1) }
	for _, tc := range []struct {
		name   string
		frames func() [][]byte
		wantOK bool   // the reveal is accepted
		err    string // PairErr contains
	}{
		{"commit then reveal", func() [][]byte { p := mkp("b", peer, 2); return [][]byte{p.PairCommit(), p.PairReveal()} }, true, ""},
		{"reveal first", func() [][]byte { p := mkp("b", peer, 2); return [][]byte{p.PairReveal(), p.PairCommit()} }, false, "before it committed"},
		{"reveal of another key than the commitment", func() [][]byte {
			p, q := mkp("b", peer, 2), mkp("b", other, 3)
			return [][]byte{p.PairCommit(), q.PairReveal()}
		}, false, "do not match"},
		{"a second, different commitment", func() [][]byte {
			p, q := mkp("b", peer, 2), mkp("b", other, 3)
			return [][]byte{p.PairCommit(), q.PairCommit()}
		}, false, "second, different commitment"},
		{"the same commitment twice", func() [][]byte {
			p := mkp("b", peer, 2)
			return [][]byte{p.PairCommit(), p.PairCommit(), p.PairReveal()}
		}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := recv()
			for _, f := range tc.frames() {
				r.Handle(f, "fe80::2")
			}
			sh, ok := r.PeerShare()
			if ok != tc.wantOK || (ok && sh.Pub != peer.Pub) {
				t.Errorf("revealed %v %+v, want %v", ok, sh, tc.wantOK)
			}
			err := r.PairErr()
			if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("PairErr %v, want %q", err, tc.err)
			}
		})
	}
}

// R-SW-38, Q-HA-20: pairing frames of another protocol version are refused with a reason, even when validly signed; a pairing frame never carries the
// pairing fields of a hello, and a hello's bytes are what version 1 nodes sign (a rolling upgrade keeps its heartbeats).
func TestDecode_RSW38_PairingVersion(t *testing.T) {
	ok := ll.Encode(key, ll.Frame{Kind: ll.KindPairCommit, PV: pairing.PairVersion, Com: strings.Repeat("ab", 32), Node: "a", Pair: "1", Iface: "x", TS: 1, Seq: 1})
	if _, err := ll.Decode(key, ok); err != nil {
		t.Fatalf("version %d: %v", pairing.PairVersion, err)
	}
	for _, pv := range []int{0, 1, pairing.PairVersion + 1} {
		b := ll.Encode(key, ll.Frame{Kind: ll.KindPairReveal, PV: pv, Node: "a", Pair: "1", Iface: "x", TS: 1, Seq: 1})
		if _, err := ll.Decode(key, b); err == nil || !strings.Contains(err.Error(), "unsupported pairing version") {
			t.Errorf("pv %d: %v", pv, err)
		}
	}
	h := string(ll.Encode(key, ll.Frame{Kind: ll.KindHello, Node: "a", Pair: "1", Iface: "x", TS: 1, Seq: 1, Pub: "K"}))
	if strings.Contains(h, `"pv"`) || strings.Contains(h, `"com"`) || strings.Contains(h, `"nonce"`) {
		t.Errorf("a hello must not carry pairing fields: %s", h)
	}
}

// R-SW-38: a replayed commitment or reveal of an earlier run is dropped by the sequence and boot rules, and cannot fill in a peer's share.
func TestHandle_RSW38_ReplayedPairingFramesAreDropped(t *testing.T) {
	c := newClock()
	rnd := rand.New(rand.NewSource(14))
	node, peer := newShare(rnd), newShare(rnd)
	b := ll.NewPath(ll.Config{Key: key, Node: "b", Pair: "51", Iface: "eth1", Now: c.Now, Boot: 2, Pub: peer.Pub, Nonce: peer.Nonce})
	commit, reveal := b.PairCommit(), b.PairReveal()
	a := ll.NewPath(ll.Config{Key: key, Node: "a", Pair: "51", Iface: "eth1", Now: c.Now, Boot: 1, Pub: node.Pub, Nonce: node.Nonce})
	a.Handle(commit, "fe80::2")
	a.Handle(reveal, "fe80::2")
	if _, ok := a.PeerShare(); !ok {
		t.Fatal("first delivery")
	}
	before := a.Verdict().Drops
	if ok, _ := a.Handle(commit, "fe80::2"); ok {
		t.Error("replayed commitment accepted")
	}
	if ok, _ := a.Handle(reveal, "fe80::2"); ok {
		t.Error("replayed reveal accepted")
	}
	if a.Verdict().Drops != before+2 {
		t.Errorf("drops %d, want %d", a.Verdict().Drops, before+2)
	}
	// an unsigned or foreign-key copy is dropped before anything is remembered
	fresh := ll.NewPath(ll.Config{Key: key, Node: "a", Pair: "51", Iface: "eth1", Now: c.Now, Boot: 1, Pub: node.Pub, Nonce: node.Nonce})
	forged := ll.Encode([]byte("another key another key another k"), ll.Frame{Kind: ll.KindPairCommit, PV: pairing.PairVersion, Com: pairing.Commit(peer), Node: "b", Pair: "51", Iface: "eth1", TS: c.Now().Unix(), Seq: 1})
	if ok, _ := fresh.Handle(forged, "fe80::2"); ok || fresh.PeerCommitted() {
		t.Error("a commitment signed with another key was accepted")
	}
}
