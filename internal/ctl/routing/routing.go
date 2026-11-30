// SPDX-License-Identifier: GPL-2.0-only

// Package routing is `dmzctl routing status`: the internal OSPF neighbours and the route count of BIRD (docs/dev/design/routing-nat-v2.md S3,
// R-RTG-4). It is read-only.
package routing

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
)

func init() { cli.Register(Spec()) }

// Spec is the `routing` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "routing", Root: cli.RootYes, Help: "internal routing: OSPF neighbours, BGP sessions and routes of BIRD",
		Desc: "dmzctl routing status: the OSPF neighbours (when routing.ospf is enabled), the BGP sessions (when routing.bgp is enabled) and the route count of BIRD. Read-only.\n",
		Subs: []*cli.Spec{{Name: "status", Help: "OSPF neighbours and the BIRD route count", Run: runStatus}},
	}
}

// birdCommands are the read-only birdc queries of the status, in the order they are printed (R-RTG-4).
var birdCommands = []struct {
	title string
	argv  []string
	ospf  bool // only when routing.ospf is enabled
	bgp   bool // only when routing.bgp is enabled (R-RTG-5)
}{
	{"OSPF neighbors", []string{"birdc", "show", "ospf", "neighbors"}, true, false},
	{"BGP sessions", []string{"birdc", "show", "protocols", `"dmzbgp_*"`}, false, true},
	{"route count", []string{"birdc", "show", "route", "count"}, false, false},
}

// runStatus runs the birdc queries through the runner and prints their answers (R-RTG-4).
func runStatus(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if m.Routing == nil {
		return c.Fail(cli.Errorf("no routing section configured (routing: needs schema_version: 2)"))
	}
	for _, q := range birdCommands {
		if (q.ospf && m.Routing.OSPF == nil) || (q.bgp && m.Routing.BGP == nil) {
			continue
		}
		r := c.ExecRaw(0, apply.Cmd{Argv: q.argv})
		c.Printf("== %s\n", q.title)
		c.Printf("%s", r.Stdout)
		if r.Err != nil {
			return c.Fail(r.Err)
		}
	}
	return 0
}
