// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var llKey = []byte("0123456789abcdef0123456789abcdef")

// peerTr is a fake ll.Transport whose peer is a scripted ll.Path: whatever the guard sends is answered with the peer's heartbeat while up.
type peerTr struct {
	mu   sync.Mutex
	peer *ll.Path
	up   bool
	out  chan []byte
}

func (t *peerTr) Send(to string, b []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.up {
		t.out <- t.peer.Heartbeat()
	}
	return nil
}
func (t *peerTr) Recv(d time.Duration) ([]byte, string, error) {
	select {
	case b := <-t.out:
		return b, "fe80::2", nil
	case <-time.After(5 * time.Millisecond):
		return nil, "", ll.ErrTimeout
	}
}
func (t *peerTr) Close() error { return nil }
func (t *peerTr) setUp(u bool) { t.mu.Lock(); t.up = u; t.mu.Unlock() }

func llModel(mode string, hb ...string) *model.Model {
	h := &model.Ha{Vrid: 51, Peer: netip.MustParseAddr("10.0.0.2"), Link: model.Link{Name: "ha0"}}
	if mode != "" {
		h.LinkMode = &model.HaLink{Mode: mode, HeartbeatInterfaces: hb}
	}
	return &model.Model{Hostname: "fw-a", Ha: h}
}

func TestLLInterfaces_QHA9_OnlyInLinkLocalMode(t *testing.T) {
	for _, c := range []struct {
		name string
		m    *model.Model
		want []string
	}{
		{"no ha.link", llModel(""), nil},
		{"mode v4", llModel("v4", "lan0"), nil},
		{"linklocal", llModel("linklocal"), []string{"ha0"}},
		{"linklocal with heartbeat interfaces", llModel("linklocal", "lan0", "ha0"), []string{"ha0", "lan0"}},
	} {
		got := LLInterfaces(c.m)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: %v, want %v", c.name, got, c.want)
			}
		}
	}
}

func TestLL_QHA9_RSW24_PathsReportedSeparatelyAndCountAsAlive(t *testing.T) {
	clock := &fakeClock{t: 1_800_000_000}
	m := llModel("linklocal", "lan0")
	trs := map[string]*peerTr{}
	var mu sync.Mutex
	open := func(iface string) (ll.Transport, error) {
		if iface == "lan0" {
			return nil, errors.New("no link-local address")
		}
		pc := ll.NewPath(ll.Config{Key: llKey, Node: "fw-b", Pair: "51", Iface: iface, Now: func() time.Time { return time.Unix(int64(clock.Now()), 0) }, Boot: 9})
		tr := &peerTr{peer: pc, up: true, out: make(chan []byte, 64)}
		mu.Lock()
		trs[iface] = tr
		mu.Unlock()
		return tr, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := StartLL(ctx, "", m, llKey, clock, open, func(string) {})
	var st []ha.LLState
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st = s.Probe(); len(st) == 2 && st[0].Up && st[1].Reason != "socket not open yet" { // lan0's own reason arrives on its own goroutine (CI run 320 read it too early)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(st) != 2 || !st[0].Up || st[0].Iface != "ha0" || st[0].PeerLL != "fe80::2" {
		t.Fatalf("ha0 should be up with the peer's address: %+v", st)
	}
	if st[1].Iface != "lan0" || st[1].Up || st[1].Reason != "no link-local address" {
		t.Fatalf("lan0 is down for its own reason: %+v", st[1])
	}
	// the guard counts it: an LL path alone is a live peer beside a dead v4 link (VRRP): held, link_down (R-SW-9), and with the injected clock past the timeout every path is down
	if c := (ha.Obs{LL: st}).Class(); c != "link_down" {
		t.Fatalf("class %s", c)
	}
	mu.Lock()
	trs["ha0"].setUp(false)
	mu.Unlock()
	clock.mu.Lock()
	clock.t += 30
	clock.mu.Unlock()
	st = s.Probe()
	if st[0].Up || (ha.Obs{LL: st}).Class() != "dead" {
		t.Fatalf("all paths down must not be alive: %+v", st)
	}
}

// Q-HA-9, R-SW-22: SIGHUP re-reads the LL interfaces and mode: a path is added, one is removed, the others keep running, and leaving linklocal mode drops all.
func TestLLPaths_QHA9_ReloadAddsAndRemovesPaths(t *testing.T) {
	clock := &fakeClock{t: 1_800_000_000}
	var mu sync.Mutex
	opened := map[string]int{}
	open := func(iface string) (ll.Transport, error) {
		mu.Lock()
		opened[iface]++
		mu.Unlock()
		return nil, errors.New("no link-local address")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := StartLL(ctx, "", llModel("v4", "lan0"), llKey, clock, open, func(string) {})
	names := func() []string {
		var out []string
		for _, p := range s.Probe() {
			out = append(out, p.Iface)
		}
		return out
	}
	if len(names()) != 0 {
		t.Fatalf("v4 mode has no LL path: %v", names())
	}
	add, rem := s.Reload(llModel("linklocal", "lan0"), llKey)
	if len(add) != 2 || len(rem) != 0 || len(names()) != 2 {
		t.Fatalf("added %v removed %v now %v", add, rem, names())
	}
	add, rem = s.Reload(llModel("linklocal", "dmz0"), llKey)
	if len(add) != 1 || add[0] != "dmz0" || len(rem) != 1 || rem[0] != "lan0" {
		t.Fatalf("added %v removed %v", add, rem)
	}
	if n := names(); len(n) != 2 || n[0] != "ha0" || n[1] != "dmz0" {
		t.Fatalf("paths %v", n)
	}
	if add, rem = s.Reload(llModel("v4"), llKey); len(add) != 0 || len(rem) != 2 || len(names()) != 0 {
		t.Fatalf("leaving linklocal: added %v removed %v now %v", add, rem, names())
	}
}
