// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// wgDumpCmd is the read GET /v1/vpn/status makes per WireGuard tunnel (R-API-38).
var wgDumpCmd = regexp.MustCompile(`^ip netns exec (\S+) wg show (\S+) dump$`)

// demoVPN answers `wg show <tunnel> dump` for the pretend box's tunnels, from the configuration on disk at each call so a device added on the page
// shows: of the peers in order, one in three connected (a handshake seconds ago, bytes growing), one last seen two hours ago, one never. Every other
// command goes to next.
type demoVPN struct {
	next  apply.Runner
	cfg   string
	start time.Time
}

func (d *demoVPN) Run(ctx context.Context, c apply.Cmd) apply.Result {
	m := wgDumpCmd.FindStringSubmatch(strings.Join(c.Argv, " "))
	if m == nil {
		return d.next.Run(ctx, c)
	}
	b, err := config.ReadFile(d.cfg)
	if err != nil {
		return apply.Result{Code: 1, Stderr: err.Error()}
	}
	v, err := config.Parse(b)
	if err != nil {
		return apply.Result{Code: 1, Stderr: err.Error()}
	}
	mod, err := model.Resolve(v)
	if err != nil {
		return apply.Result{Code: 1, Stderr: err.Error()}
	}
	now := time.Now()
	up := int64(now.Sub(d.start).Seconds()) + 600
	for _, t := range mod.Tunnels() {
		if t.Namespace != m[1] || t.Name != m[2] {
			continue
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "(hidden)\t(hidden)\t%d\toff\n", t.ListenPort)
		for i, p := range t.Peers {
			hs, rx, tx, ep := int64(0), int64(0), int64(0), "(none)"
			switch i % 3 {
			case 0:
				hs, rx, tx, ep = now.Unix()-int64(20+7*i), up*1800*int64(i+1), up*42000*int64(i+1), fmt.Sprintf("203.0.113.%d:%d", 40+i, 41000+i)
			case 1:
				hs, rx, tx, ep = now.Add(-2*time.Hour).Unix(), 3_200_000, 41_000_000, fmt.Sprintf("198.51.100.%d:%d", 60+i, 51000+i)
			}
			fmt.Fprintf(&sb, "%s\t(none)\t%s\t0.0.0.0/0\t%d\t%d\t%d\t25\n", p.PublicKey, ep, hs, rx, tx)
		}
		return apply.Result{Stdout: sb.String()}
	}
	return apply.Result{Code: 1, Stderr: "Unable to access interface: No such device"}
}
