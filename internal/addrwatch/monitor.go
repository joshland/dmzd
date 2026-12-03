// SPDX-License-Identifier: GPL-2.0-only

package addrwatch

import (
	"context"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/wanmon"
)

var (
	pingTime   = regexp.MustCompile(`time[=<]([0-9.]+) ?ms`)
	leaseDNS   = regexp.MustCompile(`(?m)^DNS=(.*)$`)
	dhcpcdDNS  = regexp.MustCompile(`(?m)^domain_name_servers='([^']*)'`)
	ipv4Fields = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
)

// LeaseDNS returns the DNS servers the WAN's DHCP lease gave: systemd-networkd's lease file for the interface, else what `dhcpcd -U` prints (dhcpcd-wan on a
// shared-WAN pair). Empty when neither says (R-ALERT-14).
func LeaseDNS(ctx context.Context, run apply.Runner, root, wan string) []string {
	if b, err := os.ReadFile(paths.RP(root, path.Join("/sys/class/net", wan, "ifindex"))); err == nil {
		if idx, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			if l, err := os.ReadFile(paths.RP(root, "/run/systemd/netif/leases/"+strconv.Itoa(idx))); err == nil {
				if m := leaseDNS.FindStringSubmatch(string(l)); m != nil {
					return v4Fields(m[1])
				}
			}
		}
	}
	r := run.Run(ctx, apply.Cmd{Argv: []string{"dhcpcd", "-U", wan}})
	if m := dhcpcdDNS.FindStringSubmatch(r.Stdout); r.OK() && m != nil {
		return v4Fields(m[1])
	}
	return nil
}

func v4Fields(s string) []string {
	var out []string
	for _, f := range strings.Fields(s) {
		if ipv4Fields.MatchString(f) {
			out = append(out, f)
		}
	}
	return out
}

// MonitorTargets turns the configured targets into addresses: the gateway of the default route on the WAN, the lease's DNS servers, the public pair and literal
// addresses. An address named twice is pinged once, under the first kind. A class that does not resolve (no default route, no lease DNS) adds nothing.
func MonitorTargets(ctx context.Context, run apply.Runner, root string, m *model.Model) []alerts.UplinkTarget {
	if m == nil || m.Wan == nil || m.Wan.Monitor == nil || m.Wan.Name == "" {
		return nil
	}
	var out []alerts.UplinkTarget
	seen := map[string]bool{}
	add := func(kind string, addrs ...string) {
		for _, a := range addrs {
			if !seen[a] {
				seen[a] = true
				out = append(out, alerts.UplinkTarget{Kind: kind, Addr: a})
			}
		}
	}
	for _, t := range m.Wan.Monitor.Targets {
		switch t {
		case wanmon.Gateway:
			r := run.Run(ctx, apply.Cmd{Argv: []string{"ip", "-4", "route", "show", "default", "dev", m.Wan.Name}})
			if sub := defaultVia.FindStringSubmatch(r.Stdout); r.OK() && sub != nil {
				add(wanmon.Gateway, sub[1])
			}
		case wanmon.DHCPDNS:
			add(wanmon.DHCPDNS, LeaseDNS(ctx, run, root, m.Wan.Name)...)
		case wanmon.Public:
			add(wanmon.Public, wanmon.PublicAddrs...)
		default:
			add("address", t)
		}
	}
	return out
}

// Ping sends one ICMP echo to addr through the WAN interface and returns whether it was answered and the round trip.
func Ping(ctx context.Context, run apply.Runner, wan, addr string) (bool, time.Duration) {
	r := run.Run(ctx, apply.Cmd{Argv: []string{"ping", "-c", "1", "-W", "1", "-I", wan, addr}})
	if !r.OK() {
		return false, 0
	}
	if m := pingTime.FindStringSubmatch(r.Stdout); m != nil {
		if ms, err := strconv.ParseFloat(m[1], 64); err == nil {
			return true, time.Duration(ms * float64(time.Millisecond))
		}
	}
	return true, 0
}

// Monitor resolves the targets and pings them all at once (R-ALERT-14). ok is false when `wan.monitor` is off.
func Monitor(ctx context.Context, run apply.Runner, root string, m *model.Model) (ts []alerts.UplinkTarget, ok bool) {
	if m == nil || m.Wan == nil || m.Wan.Monitor == nil {
		return nil, false
	}
	if _, err := os.Stat(paths.RP(root, path.Join("/sys/class/net", m.Wan.Name))); err != nil { // no WAN interface here (the standby of a shared-WAN pair): nothing to ping through
		return nil, false
	}
	ts = MonitorTargets(ctx, run, root, m)
	var wg sync.WaitGroup
	for i := range ts {
		wg.Add(1)
		go func(t *alerts.UplinkTarget) {
			defer wg.Done()
			t.Up, t.RTT = Ping(ctx, run, m.Wan.Name, t.Addr)
		}(&ts[i])
	}
	wg.Wait()
	return ts, true
}

// MonitorCache runs Monitor in the background every Every (the section's interval) and hands out the last result, so an alert collection never waits for the pings.
type MonitorCache struct {
	mu   sync.Mutex
	at   time.Time
	busy bool
	last []alerts.UplinkTarget
	have bool
}

// Get returns the last result (have is false before the first, or when the pinger is off) and starts a new round when the last is older than the interval.
func (c *MonitorCache) Get(run apply.Runner, root string, m *model.Model) ([]alerts.UplinkTarget, bool) {
	if m == nil || m.Wan == nil || m.Wan.Monitor == nil {
		c.mu.Lock()
		c.last, c.have = nil, false
		c.mu.Unlock()
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.busy && time.Since(c.at) >= m.Wan.Monitor.Interval {
		c.busy = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			ts, ok := Monitor(ctx, run, root, m)
			c.mu.Lock()
			c.last, c.have, c.at, c.busy = ts, ok, time.Now(), false
			c.mu.Unlock()
		}()
	}
	return append([]alerts.UplinkTarget(nil), c.last...), c.have
}

// Samples is the last result as metrics: dmz_uplink_target_up{target,kind} for each target and dmz_uplink_target_rtt_seconds{target,kind} for those that answered.
func (c *MonitorCache) Samples() []metrics.Sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []metrics.Sample
	for _, t := range c.last {
		l := []metrics.Label{{K: "target", V: t.Addr}, {K: "kind", V: t.Kind}}
		up := 0.0
		if t.Up {
			up = 1
		}
		out = append(out, metrics.Sample{Name: "dmz_uplink_target_up", Labels: l, Value: up})
		if t.Up && t.RTT > 0 {
			out = append(out, metrics.Sample{Name: "dmz_uplink_target_rtt_seconds", Labels: l, Value: t.RTT.Seconds()})
		}
	}
	return out
}
