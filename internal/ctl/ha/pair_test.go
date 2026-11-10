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
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

const syncKey = "0123456789abcdef0123456789abcdef"

// fakeLink is the HA link as the pair command sees it: whatever it sends is answered by the scripted peer's hello.
type fakeLink struct {
	hello []byte
	q     [][]byte
}

func (f *fakeLink) Send(to string, b []byte) error {
	if f.hello != nil {
		f.q = append(f.q, f.hello)
	}
	return nil
}
func (f *fakeLink) Recv(d time.Duration) ([]byte, string, error) {
	if len(f.q) == 0 {
		time.Sleep(time.Millisecond)
		return nil, "", ll.ErrTimeout
	}
	b := f.q[0]
	f.q = f.q[1:]
	return b, "fe80::2", nil
}
func (f *fakeLink) Close() error { return nil }

// pairEnv is a link-local shared-ha node with its sync key, a peer whose key is peerPub, and the fake link.
func pairEnv(t *testing.T, peerKeyYAML string) (e *env, peerPub string) {
	t.Helper()
	e = newEnv(t, "gateway-ha-shared-wan.yml")
	b, _ := os.ReadFile(e.cfg)
	s := "schema_version: 2\n" + strings.Replace(string(b), "  vrid: 10\n", "  vrid: 10\n  link: {mode: linklocal}\n"+peerKeyYAML, 1)
	if err := os.WriteFile(e.cfg, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	e.write("etc/dmz/ha-sync.key", syncKey+"\n")
	_ = os.Chmod(filepath.Join(e.root, "etc/dmz/ha-sync.key"), 0o600) // R-SEC-16
	_, peerPub, _ = pairing.NewKey(rand.New(rand.NewSource(42)))
	return e, peerPub
}

func (e *env) pair(t *testing.T, peerPub, stdin string, args ...string) int {
	t.Helper()
	now := func() time.Time { return time.Now() }
	link := &fakeLink{}
	if peerPub != "" {
		link.hello = ll.NewPath(ll.Config{Key: []byte(syncKey), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Now: now}).Hello()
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
	want := pairing.Code(peerPub, localPub) // the peer computes it with the keys the other way round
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
	v4 := newEnv(t, "gateway-ha-shared-wan.yml")
	if rc := v4.pair(t, "", ""); rc != 1 || !strings.Contains(v4.err.String(), "link-local HA") {
		t.Errorf("v4 mode: rc %d %q", rc, v4.err)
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
