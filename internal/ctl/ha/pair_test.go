// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll/llsim"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

const syncKey = "0123456789abcdef0123456789abcdef"

// silentLink is a link with nobody on it.
type silentLink struct{}

func (silentLink) Send(string, []byte) error { return nil }
func (silentLink) Recv(time.Duration) ([]byte, string, error) {
	time.Sleep(time.Millisecond)
	return nil, "", ll.ErrTimeout
}
func (silentLink) Close() error { return nil }

// pairEnv is a link-local shared-ha node with its sync key, a peer whose key is peerPub, and the fake link.
func pairEnv(t *testing.T, peerKeyYAML string) (e *env, peerPub string) {
	t.Helper()
	e = newEnv(t, "gateway-ha-shared-wan.yml")
	b, _ := os.ReadFile(e.cfg)
	s := "schema_version: 2\n" + strings.Replace(string(b), "  vrid: 10\n", "  vrid: 10\n"+peerKeyYAML, 1)
	if err := os.WriteFile(e.cfg, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	e.write("etc/dmz/ha/sync.key", syncKey+"\n")
	_ = os.Chmod(filepath.Join(e.root, "etc/dmz/ha/sync.key"), 0o600) // R-SEC-16
	_, peerPub, _ = pairing.NewKey(rand.New(rand.NewSource(42)))
	return e, peerPub
}

func (e *env) pair(t *testing.T, peerPub, stdin string, args ...string) int {
	t.Helper()
	now := func() time.Time { return time.Now() }
	PairInterval, PairLinger = 5*time.Millisecond, 150*time.Millisecond
	t.Cleanup(func() { PairInterval, PairLinger = 0, 0 })
	var link ll.Transport = silentLink{}
	e.peer = nil
	if peerPub != "" {
		nonce, _ := pairing.NewNonce(rand.New(rand.NewSource(43)))
		e.peer = llsim.New(ll.Config{Key: []byte(syncKey), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Nonce: nonce, Now: now})
		if e.peerTweak != nil {
			e.peerTweak(e.peer)
		}
		link = e.peer
	}
	OpenLL = func(string) (ll.Transport, error) { return link, nil }
	PairRand = rand.New(rand.NewSource(7))
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": e.cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(stdin), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: now, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"ha", "pair", "--timeout", "5"}, args...))
}

func TestPair_QHA10_ConfirmStoresThePinAndBothSidesShowTheSameCode(t *testing.T) {
	e, peerPub := pairEnv(t, "")
	if rc := e.pair(t, peerPub, "y\n"); rc != 0 {
		t.Fatalf("rc %d\n%s%s", rc, e.out, e.err)
	}
	_, localPub, err := pairing.LoadKey(e.root + "/var/lib/dmz/ha/pair.key")
	if err != nil {
		t.Fatal(err)
	}
	// the peer computes the code from its own share and the share it received from this node: the same six digits (R-SW-38)
	peerSeen, ok := e.peer.Path.PeerShare()
	if !ok || peerSeen.Pub != localPub {
		t.Fatalf("the peer did not receive this node's reveal: %+v %v", peerSeen, ok)
	}
	peerNonce, _ := pairing.NewNonce(rand.New(rand.NewSource(43)))
	want := pairing.Code(pairing.Share{Pub: peerPub, Nonce: peerNonce}, peerSeen)
	for _, s := range []string{"code          " + want, "peer key      " + pairing.Fingerprint(peerPub), "pinned."} {
		if !strings.Contains(e.out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, e.out)
		}
	}
	if p := pairing.LoadPin(e.root + "/var/lib/dmz/ha/peer.json"); p == nil || p.Peer != peerPub || p.Source != pairing.SourceConfirmed || p.Code != want {
		t.Errorf("pin %+v", p)
	}
	if st, _ := os.Stat(e.root + "/var/lib/dmz/ha/peer.json"); st.Mode().Perm() != 0o600 {
		t.Errorf("pin mode %v", st.Mode())
	}
	if !strings.Contains(e.read("var/lib/dmz/ha/pair.log"), "pair on ha0: pinned "+pairing.Fingerprint(peerPub)) {
		t.Errorf("log %q", e.read("var/lib/dmz/ha/pair.log"))
	}
	// the same peer again: nothing to do, nothing asked
	if rc := e.pair(t, peerPub, ""); rc != 0 || !strings.Contains(e.out.String(), "already pinned") {
		t.Errorf("repeat: rc %d\n%s", rc, e.out)
	}
}

// R-SW-38, report-73: under `ha add` both nodes run `ha pair --yes`, so this node confirms within milliseconds of finding the peer. A peer that started
// first is still inside its own Discover and needs this node's reveal; the link loses the first two. This node keeps announcing for the linger, so the
// peer still learns its share (in the field the first node exited 0 in 47 ms and the second box waited 90 s for a reveal).
func TestPair_RSW38_YesKeepsRevealingOverALossyLink(t *testing.T) {
	e, peerPub := pairEnv(t, "")
	e.peerTweak = func(p *llsim.Peer) { p.DropReveals = 2 }
	start := time.Now()
	if rc := e.pair(t, peerPub, "", "--yes"); rc != 0 {
		t.Fatalf("rc %d\n%s%s", rc, e.out, e.err)
	}
	if ps, ok := e.peer.Path.PeerShare(); !ok || ps.Pub == "" {
		t.Fatalf("the peer never got this node's reveal over the lossy link: %+v %v", ps, ok)
	}
	if d := time.Since(start); d < PairLinger {
		t.Errorf("returned after %v, before the linger of %v", d, PairLinger)
	}
}

// R-SW-38, Q-HA-20: a peer that reveals another key than it committed to (a key ground to fake the code), a peer of pairing protocol 1 and a peer that
// never reveals are all refused, and nothing is pinned.
func TestPair_RSW38_AttackerAndOldPeerAreRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tweak func(*llsim.Peer)
		want  string
	}{
		{"reveal does not open the commitment", func(p *llsim.Peer) {
			_, other, _ := pairing.NewKey(rand.New(rand.NewSource(77)))
			n, _ := pairing.NewNonce(rand.New(rand.NewSource(78)))
			p.Reveal = ll.NewPath(ll.Config{Key: []byte(syncKey), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 6, Pub: other, Nonce: n, Now: time.Now})
		}, "do not match its commitment"},
		{"pairing protocol 1 peer", func(p *llsim.Peer) { p.Old = true }, "pairing protocol 1"},
		{"never reveals", func(p *llsim.Peer) { p.Silent = true }, "never revealed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, peerPub := pairEnv(t, "")
			e.peerTweak = tc.tweak
			if rc := e.pair(t, peerPub, "y\n", "--timeout", "1"); rc != 1 || !strings.Contains(e.err.String(), tc.want) {
				t.Fatalf("rc %d\n%s%s", rc, e.out, e.err)
			}
			if pairing.LoadPin(e.root+"/var/lib/dmz/ha/peer.json") != nil {
				t.Error("a pin was stored")
			}
		})
	}
}

func TestPair_QHA10_DeclineStoresNothing(t *testing.T) {
	for _, in := range []string{"n\n", "\n", ""} {
		e, peerPub := pairEnv(t, "")
		if rc := e.pair(t, peerPub, in); rc != 1 || !strings.Contains(e.err.String(), "nothing was stored") {
			t.Fatalf("input %q: rc %d\n%s%s", in, rc, e.out, e.err)
		}
		if pairing.LoadPin(e.root+"/var/lib/dmz/ha/peer.json") != nil {
			t.Errorf("input %q: a pin was stored", in)
		}
		if !strings.Contains(e.read("var/lib/dmz/ha/pair.log"), "declined") {
			t.Errorf("the decline is logged")
		}
	}
}

func TestPair_QHA10_RePairReplacesAndIsLogged(t *testing.T) {
	e, oldPub := pairEnv(t, "")
	if rc := e.pair(t, oldPub, "y\n"); rc != 0 {
		t.Fatalf("first pair rc %d", rc)
	}
	_, newPub, _ := pairing.NewKey(rand.New(rand.NewSource(43)))
	if rc := e.pair(t, newPub, "y\n"); rc != 0 || !strings.Contains(e.out.String(), "REPLACES the pinned peer key "+pairing.Fingerprint(oldPub)) {
		t.Fatalf("re-pair rc %d\n%s%s", rc, e.out, e.err)
	}
	if p := pairing.LoadPin(e.root + "/var/lib/dmz/ha/peer.json"); p == nil || p.Peer != newPub || p.Prev != oldPub {
		t.Errorf("pin %+v", p)
	}
	if lg := e.read("var/lib/dmz/ha/pair.log"); !strings.Contains(lg, "re-pair on ha0: pinned "+pairing.Fingerprint(newPub)) || !strings.Contains(lg, "replaced "+pairing.Fingerprint(oldPub)) {
		t.Errorf("log %q", lg)
	}
}

func TestPair_QHA10_ConfigPeerKeyIsThePreSeed(t *testing.T) {
	_, peerPub := pairEnv(t, "")
	e, _ := pairEnv(t, "  peer_key: "+peerPub+"\n")
	if rc := e.pair(t, peerPub, ""); rc != 0 || !strings.Contains(e.out.String(), "nothing to compare") {
		t.Fatalf("matching ha.peer_key: rc %d\n%s%s", rc, e.out, e.err)
	}
	if p := pairing.LoadPin(e.root + "/var/lib/dmz/ha/peer.json"); p == nil || p.Source != pairing.SourceConfig {
		t.Errorf("pin %+v", p)
	}
	_, other, _ := pairing.NewKey(rand.New(rand.NewSource(99)))
	e2, _ := pairEnv(t, "  peer_key: "+peerPub+"\n")
	if rc := e2.pair(t, other, "y\n"); rc != 1 || !strings.Contains(e2.err.String(), "REFUSED") || pairing.LoadPin(e2.root+"/var/lib/dmz/ha/peer.json") != nil {
		t.Errorf("another key than ha.peer_key: rc %d\n%s%s", rc, e2.out, e2.err)
	}
}

func TestPair_QHA10_ShowKeyAndRefusals(t *testing.T) {
	e, _ := pairEnv(t, "")
	if rc := e.pair(t, "", "", "--show-key"); rc != 0 || !pairing.ValidPublicKey(strings.TrimSpace(strings.TrimPrefix(e.out.String(), "made this node's pair key (/var/lib/dmz/ha/pair.key, mode 0600)\n"))) {
		t.Errorf("--show-key: rc %d %q", rc, e.out)
	}
	if rc := e.pair(t, "", "", "--timeout", "1"); rc != 1 || !strings.Contains(e.err.String(), "no peer answered") {
		t.Errorf("silent link: rc %d %q", rc, e.err)
	}
	nokey := newEnv(t, "gateway-ha-vpn.yml") // the example names ha.sync_key_file (Q-HA-27) but the key file is not there yet: the hello cannot be signed
	if rc := nokey.pair(t, "", ""); rc != 1 || !strings.Contains(nokey.err.String(), "sync.key is missing") {
		t.Errorf("no sync key: rc %d %q", rc, nokey.err)
	}
}

// Q-HA-9, R-SW-36, Q-HA-10: `ha status` shows every link-local path with its key state.
func TestStatusShared_QHA9_ShowsLLPaths(t *testing.T) {
	e := sharedEnv(t)
	now := time.Now()
	e.freeze(now)
	guardFile(e, now, func(d map[string]any) {
		n := float64(now.Unix())
		d["ll_paths"] = []any{
			map[string]any{"interface": "ha0", "up": true, "last_seen": n - 1, "peer_ll": "fe80::2", "drops": 0, "reason": "", "pin": "pinned"},
			map[string]any{"interface": "lan0", "up": false, "last_seen": nil, "peer_ll": nil, "drops": 2, "reason": "no heartbeat yet", "pin": "unpinned"},
		}
	})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	for _, want := range []string{"  ll path    ha0 up, peer fe80::2, 0 dropped, key pinned, last heard 1 s ago\n",
		"  ll path    lan0 DOWN, peer -, 2 dropped, key unpinned (no heartbeat yet)\n"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("lacks %q:\n%s", want, e.out)
		}
	}
}
