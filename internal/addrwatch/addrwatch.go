// SPDX-License-Identifier: GPL-2.0-only

// Package addrwatch reads the live facts of AL-WAN-2 and AL-NET-9 (R-ALERT-10, R-ALERT-11, Q-ALERT-4): whether a node that should hold a DHCP WAN has
// its lease, and whether another MAC answers for one of this node's addresses. The daemon's alert engine and `dmzctl doctor` read them the same way.
package addrwatch

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// MaxProbes bounds the addresses one duplicate check sends probes for.
const MaxProbes = 8

type ipAddr struct {
	Ifname   string `json:"ifname"`
	AddrInfo []struct {
		Family string `json:"family"`
		Local  string `json:"local"`
		Scope  string `json:"scope"`
	} `json:"addr_info"`
}

// globalV4 is the global IPv4 addresses of each interface, from `ip -j -4 addr show`.
func globalV4(ctx context.Context, run apply.Runner) (map[string][]string, bool) {
	r := run.Run(ctx, apply.Cmd{Argv: []string{"ip", "-j", "-4", "addr", "show"}})
	if !r.OK() {
		return nil, false
	}
	var links []ipAddr
	if json.Unmarshal([]byte(r.Stdout), &links) != nil {
		return nil, false
	}
	out := map[string][]string{}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Family == "inet" && a.Scope == "global" {
				out[l.Ifname] = append(out[l.Ifname], a.Local)
			}
		}
	}
	return out, true
}

// haState is keepalived's state of this node, "" when unknown.
func haState(root string) string {
	b, _ := os.ReadFile(paths.RP(root, paths.HAStateFile))
	return strings.TrimSpace(string(b))
}

// Lease reads AL-WAN-2's facts. ok is false when the rule does not apply (the WAN is not DHCP) or the addresses cannot be read.
func Lease(ctx context.Context, run apply.Runner, root string, m *model.Model) (alerts.WANLease, bool) {
	if m == nil || !m.Wan.DHCP {
		return alerts.WANLease{}, false
	}
	addrs, ok := globalV4(ctx, run)
	if !ok {
		return alerts.WANLease{}, false
	}
	f := alerts.WANLease{Wan: m.Wan.Name, Holder: true, Lease: len(addrs[m.Wan.Name]) > 0, Client: "systemd-networkd's DHCP client"}
	if m.Ha != nil && m.Ha.Shared != nil { // a shared WAN: only the MASTER holds it, and dhcpcd-wan is its client (R-SW-46)
		f.Holder = haState(root) == "MASTER"
		st := strings.TrimSpace(run.Run(ctx, apply.Cmd{Argv: []string{"systemctl", "is-active", "dhcpcd-wan.service"}}).Stdout)
		if st == "" {
			st = "unknown"
		}
		f.Client = "dhcpcd-wan is " + st
	}
	return f, true
}

// arpReply is a line of `arping -D`: "Unicast reply from 10.0.0.1 [52:54:00:12:34:56]  0.6ms".
var arpReply = regexp.MustCompile(`reply from (\S+) \[([0-9A-Fa-f:]{17})\]`)

// ReplyMACs returns the MACs, lower case and once each, that answered for addr in the output of `arping -D` (R-ALERT-11, R-CLI-78).
func ReplyMACs(stdout, addr string) []string {
	var out []string
	seen := map[string]bool{}
	for _, mt := range arpReply.FindAllStringSubmatch(stdout, -1) {
		mac := strings.ToLower(mt[2])
		if mt[1] != addr || seen[mac] {
			continue
		}
		seen[mac] = true
		out = append(out, mac)
	}
	return out
}

// Duplicates probes every global IPv4 address this node holds on the WAN and the LAN zones with `arping -D` (a duplicate address probe: sender 0.0.0.0,
// so only another holder answers) and returns those another MAC answered for. The probes run at once, so the check takes about 3 s.
func Duplicates(ctx context.Context, run apply.Runner, m *model.Model) []alerts.Duplicate {
	if m == nil {
		return nil
	}
	addrs, ok := globalV4(ctx, run)
	if !ok {
		return nil
	}
	type probe struct{ iface, addr string }
	var ps []probe
	ifaces := []string{m.Wan.Name}
	for _, l := range m.Lans {
		ifaces = append(ifaces, l.Name)
	}
	for _, ifc := range ifaces {
		for _, a := range addrs[ifc] {
			if len(ps) < MaxProbes {
				ps = append(ps, probe{ifc, a})
			}
		}
	}
	peerMAC := peerMACs(ctx, run, m)
	var mu sync.Mutex
	var out []alerts.Duplicate
	var wg sync.WaitGroup
	for _, p := range ps {
		wg.Add(1)
		go func(p probe) {
			defer wg.Done()
			r := run.Run(ctx, apply.Cmd{Argv: []string{"arping", "-D", "-c", "2", "-w", "3", "-I", p.iface, p.addr}})
			for _, mac := range ReplyMACs(r.Stdout, p.addr) {
				mu.Lock()
				out = append(out, alerts.Duplicate{Addr: p.addr, Iface: p.iface, MAC: mac, Peer: peerMAC[mac]})
				mu.Unlock()
				return
			}
		}(p)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// peerMACs is the HA peer's MACs this node has in its neighbour table (its own LAN address and its HA address), lower case.
func peerMACs(ctx context.Context, run apply.Runner, m *model.Model) map[string]bool {
	out := map[string]bool{}
	if m.Ha == nil {
		return out
	}
	var want []netip.Addr
	if m.Ha.Shared != nil && m.Ha.Shared.PeerLan.IsValid() {
		want = append(want, m.Ha.Shared.PeerLan)
	}
	if m.Ha.PeerLanAddr.IsValid() {
		want = append(want, m.Ha.PeerLanAddr)
	}
	if m.Ha.Peer.IsValid() {
		want = append(want, m.Ha.Peer)
	}
	r := run.Run(ctx, apply.Cmd{Argv: []string{"ip", "-j", "neigh", "show"}})
	var ns []struct {
		Dst    string `json:"dst"`
		Lladdr string `json:"lladdr"`
	}
	if !r.OK() || json.Unmarshal([]byte(r.Stdout), &ns) != nil {
		return out
	}
	for _, n := range ns {
		for _, w := range want {
			if n.Dst == w.String() && n.Lladdr != "" {
				out[strings.ToLower(n.Lladdr)] = true
			}
		}
	}
	return out
}

// Cache runs Duplicates in the background at most every interval and hands out the last result, so an alert collection never waits for the probes.
type Cache struct {
	Every time.Duration
	mu    sync.Mutex
	at    time.Time
	busy  bool
	last  []alerts.Duplicate
}

// Get returns the last result and starts a new check when the last is older than Every.
func (c *Cache) Get(run apply.Runner, m *model.Model) []alerts.Duplicate {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.busy && time.Since(c.at) >= c.Every {
		c.busy = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			d := Duplicates(ctx, run, m)
			c.mu.Lock()
			c.last, c.at, c.busy = d, time.Now(), false
			c.mu.Unlock()
		}()
	}
	return c.last
}
