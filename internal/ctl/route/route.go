// SPDX-License-Identifier: GPL-2.0-only

// Package route is `dmzctl route list | add | rm`: the static routes of dmzd.yml (R-CLI-119, Q-RT-4).
//
//	dmzctl route list [--live]                                  the routes, the zone each lands in; --live: whether the kernel has it
//	dmzctl route add 10.30.0.0/16 10.20.0.254 --name branch     a route through a router on a LAN zone
//	dmzctl route rm 10.30.0.0/16
package route

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func init() { cli.Register(Spec()) }

const desc = "dmzctl route: the static routes of dmzd.yml (routes:). Each change is validated (R-RT-1), checked with nft and applied\n" +
	"under the rollback timer like every edit; --dry-run shows the change and writes nothing.\n\n" +
	"  dmzctl route list [--live]                                the routes; --live: whether the kernel has each\n" +
	"  dmzctl route add 10.30.0.0/16 10.20.0.254 --name branch   a route through a router on a LAN zone\n" +
	"  dmzctl route rm 10.30.0.0/16                              remove the route to that network\n" +
	"To change a route, remove it and add it again.\n"

// Spec is the `route` command group (R-CLI-119).
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "route", Root: cli.RootYes, Help: "list/add/remove static routes", Desc: desc,
		Subs: []*cli.Spec{
			{Name: "list", Help: "the static routes, the zone each lands in", Root: cli.RootConfig,
				Flags: []*cli.Flag{{Names: []string{"--live"}, Dest: "live", Kind: cli.Bool, Help: "also say whether the kernel has each route"}},
				Run:   runList},
			{Name: "add", Help: "add a static route",
				Flags: append([]*cli.Flag{
					{Names: []string{"--name"}, Dest: "name", Kind: cli.String, Metavar: "TEXT", Help: "a label (shown, never written to another program)"},
					{Names: []string{"--metric"}, Dest: "metric", Kind: cli.String, Metavar: "N", Help: "the route's metric"},
					{Names: []string{"--zone"}, Dest: "zone", Kind: cli.String, Metavar: "ZONE", Help: "the LAN zone of the next hop (default: the zone whose network holds VIA)"},
				}, cli.EditFlags()...),
				Args: []*cli.Arg{{Name: "net", N: cli.One, Help: "the destination network (10.30.0.0/16, 2001:db8:30::/48)"},
					{Name: "via", N: cli.One, Help: "the next hop, a router on a LAN zone (10.20.0.254)"}},
				Run: runAdd},
			{Name: "rm", Help: "remove the static route to a network", Flags: cli.EditFlags(),
				Args: []*cli.Arg{{Name: "net", N: cli.One, Help: "the destination network of the route"}},
				Run:  runRm},
		},
	}
}

// entries are the routes: of the document, in order; nil when there is none.
func entries(cfg *config.Map) []any {
	v, _ := cfg.Get("routes")
	l, _ := v.([]any)
	return l
}

func toOf(e any) string {
	m, ok := e.(*config.Map)
	if !ok {
		return ""
	}
	v, _ := m.Get("to")
	s := ctlnet.Str(v)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	return s
}

func parseNet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, cli.Errorf("'%s' is not a network (10.30.0.0/16 or 2001:db8:30::/48)", s)
	}
	return p.Masked(), nil
}

func runList(c *cli.Ctx, a *cli.Args) int {
	cfg, err := cli.LoadConfig(c.ConfigPath(a))
	if err != nil {
		return c.Fail(err)
	}
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	list := entries(cfg)
	if len(list) == 0 {
		c.Println("no static routes (add one: dmzctl route add NET VIA)")
		return 0
	}
	var kernel map[string]string
	if a.Bool("live") {
		kernel = liveRoutes(c)
	}
	head := []string{"TO", "VIA", "ZONE", "METRIC", "NAME"}
	if kernel != nil {
		head = append(head, "KERNEL")
	}
	t := [][]string{head}
	for _, r := range rows(m, list) {
		line := []string{r.To.String(), r.Via.String(), r.Zone, "-", r.Name}
		if r.Metric != 0 {
			line[3] = strconv.FormatInt(r.Metric, 10)
		}
		if kernel != nil {
			line = append(line, kernelState(kernel, r))
		}
		t = append(t, line)
	}
	fmt.Fprint(c.Stdout, cli.Table(t))
	return 0
}

// rows are the model's routes of the routes: entries (m.Routes also holds the relay subnets, R-DHCP-11), in the document's order.
func rows(m *model.Model, list []any) []model.Route {
	var out []model.Route
	for _, e := range list {
		to := toOf(e)
		for _, r := range m.Routes {
			if r.To.String() == to {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// liveRoutes is the kernel's main table by destination: the next hop of each route ("" for one without a gateway); nil when ip cannot be read.
func liveRoutes(c *cli.Ctx) map[string]string {
	out := map[string]string{}
	read := false
	for _, fam := range []string{"-4", "-6"} {
		r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", fam, "-j", "route", "show"}})
		if r.Err != nil {
			continue
		}
		var rs []struct{ Dst, Gateway string }
		if json.Unmarshal([]byte(r.Stdout), &rs) != nil {
			continue
		}
		read = true
		for _, x := range rs {
			dst := x.Dst
			if p, err := netip.ParsePrefix(dst); err == nil {
				dst = p.Masked().String()
			} else if ip, err := netip.ParseAddr(dst); err == nil {
				dst = netip.PrefixFrom(ip, ip.BitLen()).String()
			}
			if _, seen := out[dst]; !seen {
				out[dst] = x.Gateway
			}
		}
	}
	if !read {
		return nil
	}
	return out
}

func kernelState(kernel map[string]string, r model.Route) string {
	gw, ok := kernel[r.To.String()]
	switch {
	case !ok:
		return "missing"
	case gw != r.Via.String():
		return "via " + gw
	}
	return "yes"
}

func runAdd(c *cli.Ctx, a *cli.Args) int {
	to, err := parseNet(a.Str("net"))
	if err != nil {
		return c.Fail(err)
	}
	via, err := netip.ParseAddr(strings.TrimSpace(a.Str("via")))
	if err != nil {
		return c.Failf("'%s' is not an address (the next hop, for example 10.20.0.254)", a.Str("via"))
	}
	var metric int64
	if s := a.Str("metric"); s != "" {
		if metric, err = strconv.ParseInt(s, 10, 64); err != nil || metric < 0 {
			return c.Failf("--metric must be a whole number, 0 or more")
		}
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) { // routes: is in dmzd.yml (R-CFG-58)
		list := entries(cfg)
		for _, e := range list {
			if toOf(e) == to.String() {
				return "", cli.Errorf("there is already a route to %s: remove it first (dmzctl route rm %s), then add it again", to, to)
			}
		}
		r := config.NewMap()
		r.Set("to", to.String())
		r.Set("via", via.String())
		if z := a.Str("zone"); z != "" {
			r.Set("zone", z)
		}
		if metric != 0 {
			r.Set("metric", metric)
		}
		if n := a.Str("name"); n != "" {
			r.Set("name", n)
		}
		cfg.Set("routes", append(list, r))
		return fmt.Sprintf("added the route to %s via %s", to, via), nil
	})
}

func runRm(c *cli.Ctx, a *cli.Args) int {
	to, err := parseNet(a.Str("net"))
	if err != nil {
		return c.Fail(err)
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		list := entries(cfg)
		var keep []any
		var have []string
		for _, e := range list {
			if toOf(e) == to.String() {
				continue
			}
			keep = append(keep, e)
			have = append(have, toOf(e))
		}
		if len(keep) == len(list) {
			if len(have) == 0 {
				return "", cli.Errorf("there is no route to %s: there are no static routes", to)
			}
			return "", cli.Errorf("there is no route to %s; the routes go to: %s", to, strings.Join(have, ", "))
		}
		if len(keep) == 0 {
			cfg.Delete("routes")
		} else {
			cfg.Set("routes", keep)
		}
		return "removed the route to " + to.String(), nil
	})
}
