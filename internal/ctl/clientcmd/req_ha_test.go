// SPDX-License-Identifier: GPL-2.0-only

package clientcmd

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

var t0 = time.Unix(1_800_000_000, 0)

// Q-HA-7. TestWatchDecide_QHA7: the watchdog resets a peer only when its handshake is older than the threshold, it sent data since the last look and
// received nothing; never on the first sample, never inside the cooldown, never on a quiet or a live tunnel.
func TestWatchDecide_QHA7(t *testing.T) {
	cfg := WatchConfig{Threshold: 25 * time.Second, Interval: 5 * time.Second}
	type sample struct {
		at     int // seconds after t0
		hs     int // handshake age in seconds at that moment, -1 never
		rx, tx uint64
		want   bool
	}
	tests := []struct {
		name string
		s    []sample
	}{
		{"first sample never resets", []sample{{0, 60, 100, 100, false}}},
		{"stalled: data out, nothing in, handshake old", []sample{{0, 20, 100, 100, false}, {5, 25, 100, 200, false}, {10, 30, 100, 300, true}}},
		{"handshake still young: wait", []sample{{0, 5, 100, 100, false}, {5, 10, 100, 200, false}, {10, 15, 100, 300, false}}},
		{"data comes back: alive", []sample{{0, 40, 100, 100, false}, {5, 45, 200, 200, false}, {10, 50, 300, 300, false}}},
		{"quiet tunnel (nothing sent)", []sample{{0, 90, 100, 100, false}, {5, 95, 100, 100, false}, {10, 100, 100, 100, false}}},
		{"cooldown: one reset, then wait", []sample{{0, 40, 100, 100, false}, {5, 45, 100, 200, true}, {10, 50, 100, 300, false}, {20, 60, 100, 400, false},
			{40, 80, 100, 500, true}}},
		{"counters reset after the re-add: no reset on that sample", []sample{{0, 40, 100, 100, false}, {5, 45, 100, 200, true}, {10, -1, 0, 0, false}}},
		{"never a handshake: aged from the start of the watch", []sample{{0, -1, 0, 10, false}, {10, -1, 0, 20, false}, {30, -1, 0, 30, true}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &peerState{}
			for i, s := range tc.s {
				p := Peer{Key: "K", Rx: s.rx, Tx: s.tx}
				now := t0.Add(time.Duration(s.at) * time.Second)
				if s.hs >= 0 {
					p.Handshake = now.Add(-time.Duration(s.hs) * time.Second)
				}
				got, why := decide(st, p, now, t0, cfg)
				if got != s.want {
					t.Errorf("sample %d: reset=%v (%s), want %v", i, got, why, s.want)
				}
			}
		})
	}
}

type fakeTunnel struct {
	frames [][]Peer
	i      int
	reset  []string
	resetP []Peer
	conf   map[string]string
	pinned []string // "key endpoint"
}

func (f *fakeTunnel) Configured() map[string]string { return f.conf }
func (f *fakeTunnel) Pin(p Peer, ep string) error {
	f.pinned = append(f.pinned, p.Key+" "+ep)
	return nil
}

func (f *fakeTunnel) Peers() ([]Peer, error) {
	p := f.frames[min(f.i, len(f.frames)-1)]
	f.i++
	return p, nil
}
func (f *fakeTunnel) Reset(p Peer) error {
	f.reset = append(f.reset, p.Key)
	f.resetP = append(f.resetP, p)
	return nil
}

// Q-HA-7. TestWatchLoop_QHA7: the loop reads, decides per peer and resets only the stalled one, with a log line; it stops when the sleep says so.
func TestWatchLoop_QHA7(t *testing.T) {
	var frames [][]Peer
	for i := 0; i < 5; i++ { // peer A stalls from the second look, peer B keeps receiving
		at := t0.Add(time.Duration(i*5) * time.Second)
		frames = append(frames, []Peer{
			{Key: "AAAAAAAAAAAA", Handshake: at.Add(-40 * time.Second), Rx: 100, Tx: uint64(100 + 10*i)},
			{Key: "BBBBBBBBBBBB", Handshake: at.Add(-40 * time.Second), Rx: uint64(100 + 10*i), Tx: uint64(100 + 10*i)},
		})
	}
	ft := &fakeTunnel{frames: frames}
	var logs []string
	n := 0
	Watch(context.Background(), ft, WatchConfig{Threshold: 25 * time.Second, Interval: 5 * time.Second},
		func() time.Time { return t0.Add(time.Duration(n*5) * time.Second) },
		func(context.Context, time.Duration) bool { n++; return n < 5 },
		func(f string, a ...any) { logs = append(logs, strings.TrimSpace(sprintf(f, a...))) })
	if len(ft.reset) != 1 || ft.reset[0] != "AAAAAAAAAAAA" {
		t.Fatalf("reset %v, want only peer A once", ft.reset)
	}
	if len(logs) < 1 || !strings.Contains(logs[0], "AAAAAAAA") || !strings.Contains(logs[0], "starting a new handshake") {
		t.Errorf("log %q", logs)
	}
}

func sprintf(f string, a ...any) string {
	return strings.TrimSpace(strings.ReplaceAll(fmt.Sprintf(f, a...), "\n", " "))
}

// Q-HA-7. TestParseDump_QHA7: the dump's peer lines are read (endpoint, allowed IPs, handshake, counters, keepalive, preshared key); the interface line with the private key is skipped.
func TestParseDump_QHA7(t *testing.T) {
	dump := "PRIVATEKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\tPUB=\t51820\toff\n" +
		"PEER1=\tPSK1=\t10.77.9.170:51820\t10.99.0.1/32,192.168.17.0/24\t1793425453\t4796\t4916\t25\n" +
		"PEER2=\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
	ps := ParseDump(dump)
	if len(ps) != 2 {
		t.Fatalf("%d peers", len(ps))
	}
	p := ps[0]
	if p.Key != "PEER1=" || p.PSK != "PSK1=" || p.Endpoint != "10.77.9.170:51820" || len(p.AllowedIPs) != 2 || p.Handshake.Unix() != 1793425453 || p.Rx != 4796 || p.Tx != 4916 || p.Keepalive != 25 {
		t.Errorf("peer 1: %+v", p)
	}
	q := ps[1]
	if q.PSK != "" || q.Endpoint != "" || len(q.AllowedIPs) != 0 || !q.Handshake.IsZero() || q.Keepalive != 0 {
		t.Errorf("peer 2: %+v", q)
	}
	for _, p := range ps {
		if strings.Contains(p.Key+p.PSK+p.Endpoint, "PRIVATEKEY") {
			t.Error("the private key was kept")
		}
	}
}

type recWG struct {
	log     []string
	stdin   []string
	failAdd int
}

func (r *recWG) Run(_ context.Context, c apply.Cmd) apply.Result {
	r.log = append(r.log, c.String())
	r.stdin = append(r.stdin, c.Stdin)
	if len(c.Argv) > 5 && c.Argv[4] != "" && c.Argv[5] != "remove" && r.failAdd > 0 {
		r.failAdd--
		return apply.Result{Code: 1, Stderr: "no\n"}
	}
	return apply.Result{}
}

// Q-HA-7. TestReset_QHA7: the peer is removed and added back with its endpoint, allowed IPs, keepalive and (from stdin, not argv) its preshared key; a failed add is
// tried once more.
func TestReset_QHA7(t *testing.T) {
	p := Peer{Key: "PEER1=", PSK: "PSK1=", Endpoint: "10.77.9.170:51820", AllowedIPs: []string{"10.99.0.1/32", "192.168.17.0/24"}, Keepalive: 25}
	tests := []struct {
		name     string
		p        Peer
		failAdd  int
		wantCmds []string
		wantErr  bool
	}{
		{"with a preshared key", p, 0, []string{
			"wg set wgr0 peer PEER1= remove",
			"wg set wgr0 peer PEER1= endpoint 10.77.9.170:51820 allowed-ips 10.99.0.1/32,192.168.17.0/24 persistent-keepalive 25 preshared-key /dev/stdin"}, false},
		{"without", Peer{Key: "P2=", Endpoint: "1.2.3.4:5", AllowedIPs: []string{"10.0.0.0/8"}}, 0, []string{
			"wg set wgr0 peer P2= remove", "wg set wgr0 peer P2= endpoint 1.2.3.4:5 allowed-ips 10.0.0.0/8 persistent-keepalive 0"}, false},
		{"add retried once", p, 1, []string{"wg set wgr0 peer PEER1= remove", "ADD", "ADD"}, false},
		{"add fails twice", p, 2, []string{"wg set wgr0 peer PEER1= remove", "ADD", "ADD"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &recWG{failAdd: tc.failAdd}
			c := &cli.Ctx{Runner: r}
			err := wgTunnel{c: c, iface: "wgr0"}.Reset(tc.p)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err %v", err)
			}
			if len(r.log) != len(tc.wantCmds) {
				t.Fatalf("commands %q", r.log)
			}
			for i, w := range tc.wantCmds {
				if w != "ADD" && r.log[i] != w {
					t.Errorf("cmd %d: %q, want %q", i, r.log[i], w)
				}
			}
			for i, l := range r.log {
				if strings.Contains(l, "PSK1=") {
					t.Errorf("the preshared key is in argv: %q (cmd %d)", l, i)
				}
			}
			if tc.p.PSK != "" && r.stdin[1] != "PSK1=\n" {
				t.Errorf("stdin of the add %q", r.stdin[1])
			}
		})
	}
}

// Q-HA-7. TestParseConf_QHA7: the configured endpoint of every [Peer] is read from the client's .conf; sections without both keys are ignored.
func TestParseConf_QHA7(t *testing.T) {
	conf := "[Interface]\nPrivateKey = PRIV=\nAddress = 10.99.0.2/24\n\n[Peer]\nPublicKey = PEER1=\nAllowedIPs = 10.99.0.1/32\nEndpoint = 10.77.9.170:51820\n\n" +
		"[Peer]\nPublicKey = PEER2=\nAllowedIPs = 0.0.0.0/0\n\n[Peer]\nEndpoint = 1.2.3.4:5\n\n[Peer]\nPublicKey = PEER3=\nEndpoint = vpn.example.net:51820\n"
	got := ParseConf(conf)
	if len(got) != 2 || got["PEER1="] != "10.77.9.170:51820" || got["PEER3="] != "vpn.example.net:51820" {
		t.Errorf("%v", got)
	}
	for _, v := range got {
		if strings.Contains(v, "PRIV") {
			t.Error("the private key was read")
		}
	}
}

// Q-HA-7. TestWatchPin_QHA7: a peer whose observed endpoint differs from the configured IP endpoint is pinned back (logged once per roamed address, no reset on
// its own); a name is never compared; a peer with no configured endpoint is left alone; a reset re-adds the peer with the configured endpoint.
func TestWatchPin_QHA7(t *testing.T) {
	const vip, own = "10.77.9.170:51820", "10.77.9.160:51820"
	tests := []struct {
		name      string
		conf      map[string]string
		endpoints []string // the observed endpoint at each look (data flows, answered: no reset)
		stalled   bool     // sent and heard nothing from the second look: a reset follows
		wantPins  int
		wantLogs  int
		wantReset string // endpoint of the reset, "" none
	}{
		{"on the VIP: nothing", map[string]string{"K": vip}, []string{vip, vip, vip}, false, 0, 0, ""},
		{"roamed to the node's own address: pinned back, logged once", map[string]string{"K": vip}, []string{vip, own, own, own}, false, 3, 1, ""},
		{"roamed twice: logged twice", map[string]string{"K": vip}, []string{own, vip, "10.77.9.161:51820"}, false, 2, 2, ""},
		{"a configured name is not compared", map[string]string{"K": "vpn.example.net:51820"}, []string{own, own}, false, 0, 0, ""},
		{"no configured endpoint: left alone", map[string]string{}, []string{own, own}, false, 0, 0, ""},
		{"never seen an endpoint: nothing to pin", map[string]string{"K": vip}, []string{"", ""}, false, 0, 0, ""},
		{"reset goes to the configured endpoint, not the roamed one", map[string]string{"K": vip}, []string{own, own, own, own, own}, true, 5, 1, vip},
		{"reset with a configured name keeps the name", map[string]string{"K": "vpn.example.net:51820"}, []string{own, own, own, own, own}, true, 0, 0, "vpn.example.net:51820"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var frames [][]Peer
			for i, ep := range tc.endpoints {
				at := t0.Add(time.Duration(i*5) * time.Second)
				p := Peer{Key: "K", Endpoint: ep, Handshake: at.Add(-40 * time.Second), Rx: 100, Tx: uint64(100 + 10*i)}
				if !tc.stalled {
					p.Rx = uint64(100 + 10*i)
				}
				frames = append(frames, []Peer{p})
			}
			ft := &fakeTunnel{frames: frames, conf: tc.conf}
			var logs []string
			n := 0
			Watch(context.Background(), ft, WatchConfig{Threshold: 25 * time.Second, Interval: 5 * time.Second},
				func() time.Time { return t0.Add(time.Duration(n*5) * time.Second) },
				func(context.Context, time.Duration) bool { n++; return n < len(tc.endpoints) },
				func(f string, a ...any) { logs = append(logs, sprintf(f, a...)) })
			pinLogs := 0
			for _, l := range logs {
				if strings.Contains(l, "pinned back") {
					pinLogs++
				}
			}
			if len(ft.pinned) != tc.wantPins || pinLogs != tc.wantLogs {
				t.Errorf("pins %v, pin logs %d (%q), want %d and %d", ft.pinned, pinLogs, logs, tc.wantPins, tc.wantLogs)
			}
			for _, pin := range ft.pinned {
				if pin != "K "+tc.conf["K"] {
					t.Errorf("pinned %q", pin)
				}
			}
			switch {
			case tc.wantReset == "" && len(ft.reset) != 0:
				t.Errorf("unexpected reset %v", ft.reset)
			case tc.wantReset != "" && (len(ft.resetP) != 1 || ft.resetP[0].Endpoint != tc.wantReset):
				t.Errorf("reset %+v, want endpoint %s", ft.resetP, tc.wantReset)
			}
		})
	}
}
