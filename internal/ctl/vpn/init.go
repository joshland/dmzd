// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
)

// R-CLI-32 `vpn init`.
func runInit(c *cli.Ctx, a *cli.Args) int {
	ns := a.Str("ns")
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		vpn := gmap(gget(cfg, "vpn"))
		if vpn == nil {
			vpn = config.NewMap()
			cfg.Set("vpn", vpn)
		}
		if _, ok := vpn.Get(ns); ok {
			return "", cli.Errorf("namespace '%s' already exists", ns)
		}
		transit := a.Str("transit")
		if transit == "" {
			t, err := freeTransit(cfg)
			if err != nil {
				return "", err
			}
			transit = t
		}
		entry := newMap("transit", transit, "tunnels", []any{})
		vpn.Set(ns, entry)
		if tn := a.Str("tunnel"); tn != "" {
			t, err := newTunnel(cfg, tn, a.Int("port"), a.Str("address"), a.Str("endpoint"), enrol.TunnelPool, 24)
			if err != nil {
				return "", err
			}
			entry.Set("tunnels", []any{t})
		}
		return fmt.Sprintf("added VPN namespace '%s'", ns), nil
	})
}
