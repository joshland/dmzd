// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-IPSEC-17, the WireGuard side: the interface packet counters, the rekey counter and the round trip through a tunnel.

const (
	wgProbeEvery = 15 * time.Second // a tunnel is probed at most this often, in the background
	wgProbeMax   = 16               // peers probed per round
)

type wgProbe struct{ ns, iface, peer, addr string }

type wgKey struct{ ns, iface, peer string }

// wgState keeps what one collection cannot know: the last handshake seen per peer (a change is a rekey) and the last round trips.
type wgState struct {
	mu   sync.Mutex
	hs   map[wgKey]float64
	n    map[wgKey]float64
	rtts map[wgKey]float64
	at   time.Time
	busy bool
}

// rekeys counts a handshake that differs from the last one seen; the first sight of a peer counts nothing.
func (w *wgState) rekeys(ns, iface, peer string, handshake float64) float64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.hs == nil {
		w.hs, w.n, w.rtts = map[wgKey]float64{}, map[wgKey]float64{}, map[wgKey]float64{}
	}
	k := wgKey{ns, iface, peer}
	if last, seen := w.hs[k]; seen && handshake != last && handshake > 0 {
		w.n[k]++
	}
	w.hs[k] = handshake
	return w.n[k]
}

func (w *wgState) rtt(ns, iface, peer string) (float64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	v, ok := w.rtts[wgKey{ns, iface, peer}]
	return v, ok
}

// refresh starts a round of probes in the background when the last is older than wgProbeEvery. A peer that stops answering loses its sample.
func (w *wgState) refresh(run apply.Runner, probes []wgProbe) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busy || time.Since(w.at) < wgProbeEvery || len(probes) == 0 {
		return
	}
	if len(probes) > wgProbeMax {
		probes = probes[:wgProbeMax]
	}
	w.busy = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		got := map[wgKey]float64{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, p := range probes {
			wg.Add(1)
			go func(p wgProbe) {
				defer wg.Done()
				argv := []string{"ping", "-c", "1", "-W", "1", "-I", p.iface, p.addr}
				if p.ns != "" {
					argv = append([]string{"ip", "netns", "exec", p.ns}, argv...)
				}
				r := run.Run(ctx, apply.Cmd{Argv: argv})
				if !r.OK() {
					return
				}
				if v, ok := pingTime(r.Stdout); ok {
					mu.Lock()
					got[wgKey{p.ns, p.iface, p.peer}] = v
					mu.Unlock()
				}
			}(p)
		}
		wg.Wait()
		w.mu.Lock()
		w.rtts, w.at, w.busy = got, time.Now(), false
		w.mu.Unlock()
	}()
}

// pingTime reads "time=0.412 ms" of ping's output, in seconds.
func pingTime(out string) (float64, bool) {
	i := strings.Index(out, "time=")
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(out[i+5:])
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	if len(f) > 1 && strings.HasPrefix(f[1], "us") {
		return v / 1e6, true
	}
	return v / 1e3, true
}

// hostAddr is the first single-host address (/32 or /128) of an allowed-ips list, or "": a peer with a whole network behind it is not probed, because
// its tunnel address is not known.
func hostAddr(allowed string) string {
	for _, a := range strings.Split(allowed, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(a))
		if err == nil && p.Bits() == p.Addr().BitLen() {
			return p.Addr().String()
		}
	}
	return ""
}

// wgInterfaceStats exports the packet counters of every WireGuard interface of a namespace (`ip -j -s link show type wireguard`).
func (s *Source) wgInterfaceStats(ctx context.Context, ns string, add func(string, float64, ...string)) {
	argv := []string{"ip", "-j", "-s", "link", "show", "type", "wireguard"}
	if ns != "" {
		argv = append([]string{"ip", "netns", "exec", ns}, argv...)
	}
	r := s.Run.Run(ctx, apply.Cmd{Argv: argv})
	if !r.OK() {
		return
	}
	var links []struct {
		Ifname string `json:"ifname"`
		Stats  struct {
			Rx struct {
				Packets float64 `json:"packets"`
			} `json:"rx"`
			Tx struct {
				Packets float64 `json:"packets"`
			} `json:"tx"`
		} `json:"stats64"`
	}
	if json.Unmarshal([]byte(r.Stdout), &links) != nil {
		return
	}
	for _, l := range links {
		t := []string{"tunnel", l.Ifname, "kind", "wireguard"}
		if ns != "" {
			t = append(t, "namespace", ns)
		}
		add("dmz_vpn_tunnel_packets_total", l.Stats.Rx.Packets, append(append([]string{}, t...), "direction", "in")...)
		add("dmz_vpn_tunnel_packets_total", l.Stats.Tx.Packets, append(append([]string{}, t...), "direction", "out")...)
	}
}
