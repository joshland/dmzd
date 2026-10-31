// SPDX-License-Identifier: GPL-2.0-only

package clientcmd

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// Q-HA-7 (option A, decided 2026-10-31): after a VRRP failover the new master has no session with a road warrior, and the client's kernel does not start a
// new handshake while its (dead) session still carries its data (rig phase X, runs 36 to 42). `dmz-client watch` is the client-side watchdog: when the
// latest handshake is older than the threshold, the client sent data since the last look and received nothing, the peer is removed and added again with
// the same endpoint, allowed IPs, keepalive and preshared key. Removing a peer destroys its keypairs, so the next packet (or its keepalive) must
// start a handshake with whoever now answers the endpoint; setting the same endpoint or keepalive on a peer that still holds a valid session would not.

// WatchConfig is the watchdog's timing. Cooldown is the least time between two resets of one peer (0: the threshold).
type WatchConfig struct {
	Threshold, Interval, Cooldown time.Duration
}

func (c WatchConfig) cooldown() time.Duration {
	if c.Cooldown > 0 {
		return c.Cooldown
	}
	return c.Threshold
}

// Peer is one line of `wg show <if> dump`.
type Peer struct {
	Key, Endpoint, PSK string
	AllowedIPs         []string
	Keepalive          int       // seconds, 0 off
	Handshake          time.Time // zero: never
	Rx, Tx             uint64
}

// Tunnel is the interface the watchdog reads and resets; tests replace it.
type Tunnel interface {
	Peers() ([]Peer, error)
	Reset(p Peer) error
}

type peerState struct {
	seen     bool
	rx, tx   uint64
	lastKick time.Time
}

// decide looks at one sample of a peer (Q-HA-7): it returns true when the peer is to be reset, and why. started is when the watch began; a peer that
// never had a handshake is aged from there.
func decide(st *peerState, p Peer, now, started time.Time, cfg WatchConfig) (bool, string) {
	sent := st.seen && p.Tx > st.tx
	got := p.Rx != st.rx // any change, up or a reset counter, is a sign of life
	first := !st.seen
	st.seen, st.rx, st.tx = true, p.Rx, p.Tx
	if first || !sent || got {
		return false, ""
	}
	since := started
	if !p.Handshake.IsZero() {
		since = p.Handshake
	}
	age := now.Sub(since)
	if age <= cfg.Threshold {
		return false, ""
	}
	if !st.lastKick.IsZero() && now.Sub(st.lastKick) < cfg.cooldown() {
		return false, ""
	}
	st.lastKick = now
	return true, fmt.Sprintf("last handshake %s ago, sent data and heard nothing", age.Round(time.Second))
}

// Watch runs the loop until ctx ends. sleep returns false when ctx ended; now and sleep are injected for tests.
func Watch(ctx context.Context, t Tunnel, cfg WatchConfig, now func() time.Time, sleep func(context.Context, time.Duration) bool, logf func(string, ...any)) {
	started := now()
	states := map[string]*peerState{}
	for {
		peers, err := t.Peers()
		if err != nil {
			logf("cannot read the tunnel: %v", err)
		}
		for _, p := range peers {
			st := states[p.Key]
			if st == nil {
				st = &peerState{}
				states[p.Key] = st
			}
			kick, why := decide(st, p, now(), started, cfg)
			if !kick {
				continue
			}
			logf("peer %s: %s: starting a new handshake", shortKey(p.Key), why)
			if err := t.Reset(p); err != nil {
				logf("peer %s: reset failed: %v", shortKey(p.Key), err)
			}
		}
		if !sleep(ctx, cfg.Interval) {
			return
		}
	}
}

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8]
	}
	return k
}

// ParseDump reads the peer lines of `wg show <if> dump` (the first line is the interface and holds the private key; it is skipped and never kept).
func ParseDump(dump string) []Peer {
	lines := strings.Split(strings.TrimSpace(dump), "\n")
	var out []Peer
	for _, ln := range lines[min(1, len(lines)):] {
		f := strings.Split(ln, "\t")
		if len(f) < 8 {
			continue
		}
		p := Peer{Key: f[0], PSK: none(f[1]), Endpoint: none(f[2])}
		if a := none(f[3]); a != "" {
			p.AllowedIPs = strings.Split(a, ",")
		}
		if n, err := strconv.ParseInt(f[4], 10, 64); err == nil && n > 0 {
			p.Handshake = time.Unix(n, 0)
		}
		p.Rx, _ = strconv.ParseUint(f[5], 10, 64)
		p.Tx, _ = strconv.ParseUint(f[6], 10, 64)
		if n, err := strconv.Atoi(f[7]); err == nil {
			p.Keepalive = n
		}
		out = append(out, p)
	}
	return out
}

func none(s string) string {
	if s == "(none)" {
		return ""
	}
	return s
}

// wgTunnel is the real interface, driven through the Runner.
type wgTunnel struct {
	c     *cli.Ctx
	iface string
}

func (w wgTunnel) Peers() ([]Peer, error) {
	r, err := wg(w.c, "", "wg", "show", w.iface, "dump")
	if err != nil {
		return nil, err
	}
	if r.Code != 0 {
		return nil, fmt.Errorf("wg show %s dump: %s", w.iface, strings.TrimSpace(r.Stderr))
	}
	return ParseDump(r.Stdout), nil
}

// Reset removes the peer and adds it back as it was. If the add fails it is tried once more: a peer left out would cut the tunnel for good.
func (w wgTunnel) Reset(p Peer) error {
	if r, err := wg(w.c, "", "wg", "set", w.iface, "peer", p.Key, "remove"); err != nil || r.Code != 0 {
		if err == nil {
			err = fmt.Errorf("wg set peer remove: %s", strings.TrimSpace(r.Stderr))
		}
		return err
	}
	argv := []string{"wg", "set", w.iface, "peer", p.Key}
	if p.Endpoint != "" {
		argv = append(argv, "endpoint", p.Endpoint)
	}
	if len(p.AllowedIPs) > 0 {
		argv = append(argv, "allowed-ips", strings.Join(p.AllowedIPs, ","))
	}
	argv = append(argv, "persistent-keepalive", strconv.Itoa(p.Keepalive))
	stdin := ""
	if p.PSK != "" {
		argv = append(argv, "preshared-key", "/dev/stdin")
		stdin = p.PSK + "\n"
	}
	var last error
	for try := 0; try < 2; try++ {
		r, err := wg(w.c, stdin, argv...)
		if err == nil && r.Code == 0 {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("wg set peer add: %s", strings.TrimSpace(r.Stderr))
		}
		last = err
	}
	return last
}

func (h *handler) watch(c *cli.Ctx, a *cli.Args) int {
	path, err := confFor(dirOf(a), a.Str("tunnel"))
	if err != nil {
		return c.Fail(err)
	}
	cfg := WatchConfig{Threshold: time.Duration(a.Int("threshold")) * time.Second, Interval: time.Duration(a.Int("interval")) * time.Second,
		Cooldown: time.Duration(a.Int("cooldown")) * time.Second}
	if cfg.Threshold <= 0 || cfg.Interval <= 0 {
		return c.Fail(cli.Errorf("--threshold and --interval are seconds greater than zero"))
	}
	iface := strings.TrimSuffix(filepath.Base(path), ".conf")
	ctx := c.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	logf := func(f string, args ...any) {
		fmt.Fprintf(c.Stdout, "%s dmz-client watch %s: %s\n", time.Now().UTC().Format(time.RFC3339), iface, fmt.Sprintf(f, args...))
	}
	logf("watching: a handshake older than %s with data sent and nothing received starts a new one (Q-HA-7)", cfg.Threshold)
	Watch(ctx, wgTunnel{c: c, iface: iface}, cfg, time.Now, func(ctx context.Context, d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}, logf)
	return 0
}
