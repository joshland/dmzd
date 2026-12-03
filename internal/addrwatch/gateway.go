// SPDX-License-Identifier: GPL-2.0-only

package addrwatch

import (
	"context"
	"regexp"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var defaultVia = regexp.MustCompile(`(?m)^default via ([0-9.]+)`)

// Gateway pings the WAN gateway of an HA node through the WAN interface, the check keepalived's dmz_wan_check makes (AL-WAN-3, R-ALERT-13). ok is false
// when the rule does not apply: not an HA node, no WAN interface here (a shared-WAN standby), or no default route to ping. up is the answer of one ping.
func Gateway(ctx context.Context, run apply.Runner, m *model.Model) (g alerts.WANGateway, ok bool) {
	if m == nil || m.Ha == nil || m.Wan.Name == "" {
		return g, false
	}
	r := run.Run(ctx, apply.Cmd{Argv: []string{"ip", "-4", "route", "show", "default", "dev", m.Wan.Name}})
	sub := defaultVia.FindStringSubmatch(r.Stdout)
	if !r.OK() || sub == nil {
		return g, false
	}
	p := run.Run(ctx, apply.Cmd{Argv: []string{"ping", "-c", "1", "-W", "1", "-I", m.Wan.Name, sub[1]}})
	return alerts.WANGateway{Wan: m.Wan.Name, Gateway: sub[1], Up: p.OK()}, true
}

// GatewayCache runs Gateway in the background at most every Every and hands out the last result, so an alert collection never waits for the ping.
type GatewayCache struct {
	Every time.Duration
	mu    sync.Mutex
	at    time.Time
	busy  bool
	last  alerts.WANGateway
	have  bool
}

// Get returns the last result (have is false before the first one, or when the rule does not apply) and starts a new check when the last is older than Every.
func (c *GatewayCache) Get(run apply.Runner, m *model.Model) (alerts.WANGateway, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.busy && time.Since(c.at) >= c.Every {
		c.busy = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			g, ok := Gateway(ctx, run, m)
			c.mu.Lock()
			c.last, c.have, c.at, c.busy = g, ok, time.Now(), false
			c.mu.Unlock()
		}()
	}
	return c.last, c.have
}
