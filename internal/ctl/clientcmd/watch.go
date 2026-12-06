// SPDX-License-Identifier: GPL-2.0-only

package clientcmd

import (
	"context"
	"fmt"
	"net/netip"
	"os"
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

// Run 43 follow-up (Q-HA-7): WireGuard follows the source address of the last valid packet, so a server that starts a handshake from its own address (not the
// VIP) pulls the client's endpoint onto that node, and the client then no longer follows a failover. The watchdog therefore also pins each peer's endpoint
// to the configured one (an IP literal in the client's .conf; a name is resolved by wg and not compared) whenever the observed endpoint differs, which forces
// no handshake, and a reset re-adds the peer with the configured endpoint, not the roamed one.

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
	Configured() map[string]string     // public key -> the endpoint of the client's .conf
	Pin(p Peer, endpoint string) error // set the peer's endpoint, nothing else
}

type peerState struct {
	seen     bool
	rx, tx   uint64
	lastKick time.Time
	roamed   string // the last roamed endpoint that was logged
}

// pinnable reports whether the configured endpoint can be compared with what `wg show` prints: an address and port, not a name.
func pinnable(endpoint string) bool {
	_, err := netip.ParseAddrPort(endpoint)
	return err == nil
}

// ParseConf reads the peers of a wg config (`[Peer]` sections with PublicKey and Endpoint) into key -> endpoint.
func ParseConf(text string) map[string]string {
	out := map[string]string{}
	var key, ep string
	flush := func() {
		if key != "" && ep != "" {
			out[key] = ep
		}
		key, ep = "", ""
	}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case strings.EqualFold(ln, "[Peer]"):
			flush()
		case strings.HasPrefix(ln, "["):
			flush()
		default:
			k, v, ok := strings.Cut(ln, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "publickey":
				key = strings.TrimSpace(v)
			case "endpoint":
				ep = strings.TrimSpace(v)
			}
		}
	}
	flush()
	return out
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
// R-CLI-102: dmz-client watch, the road warrior's watchdog (Q-HA-7)
func Watch(ctx context.Context, t Tunnel, cfg WatchConfig, now func() time.Time, sleep func(context.Context, time.Duration) bool, logf func(string, ...any)) {
	started := now()
	states := map[string]*peerState{}
	for {
		peers, err := t.Peers()
		if err != nil {
			logf("cannot read the tunnel: %v", err)
		}
		configured := t.Configured()
		for _, p := range peers {
			st := states[p.Key]
			if st == nil {
				st = &peerState{}
				states[p.Key] = st
			}
			if want := configured[p.Key]; want != "" {
				if pinnable(want) && p.Endpoint != "" && p.Endpoint != want {
					if st.roamed != p.Endpoint {
						st.roamed = p.Endpoint
						logf("peer %s: the endpoint moved to %s, pinned back to the configured %s", shortKey(p.Key), p.Endpoint, want)
					}
					if err := t.Pin(p, want); err != nil {
						logf("peer %s: cannot pin the endpoint: %v", shortKey(p.Key), err)
					}
				}
				p.Endpoint = want // a reset goes back to the configured endpoint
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
	conf  string // the client's .conf, read for the configured endpoints
}

func (w wgTunnel) Configured() map[string]string {
	b, err := os.ReadFile(w.conf)
	if err != nil {
		return nil
	}
	return ParseConf(string(b))
}

func (w wgTunnel) Pin(p Peer, endpoint string) error {
	r, err := wg(w.c, "", "wg", "set", w.iface, "peer", p.Key, "endpoint", endpoint)
	if err != nil {
		return err
	}
	if r.Code != 0 {
		return fmt.Errorf("wg set peer endpoint: %s", strings.TrimSpace(r.Stderr))
	}
	return nil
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
	Watch(ctx, wgTunnel{c: c, iface: iface, conf: path}, cfg, time.Now, func(ctx context.Context, d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}, logf)
	return 0
}
