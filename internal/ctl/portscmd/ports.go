// SPDX-License-Identifier: GPL-2.0-only

// Package portscmd is `dmzctl ports`: what the configuration opens, per address (R-FW-44, R-CLI-99).
package portscmd

import (
	"encoding/json"
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/ports"
)

func init() { cli.Register(Spec()) }

// Spec is the `ports` command.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "ports", Root: cli.RootConfig, Help: "ports the configuration opens, per address",
		Flags: []*cli.Flag{
			{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Help: "only this address"},
			{Names: []string{"--interface"}, Dest: "interface", Kind: cli.String, Help: "only this interface"},
			{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "machine-readable output"},
		},
		Run: run,
	}
}

func run(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	rows := ports.Filter(ports.List(m), a.Str("address"), a.Str("interface"))
	if a.Bool("json") {
		b, _ := json.MarshalIndent(rows, "", "  ")
		c.Println(string(b))
		return 0
	}
	if len(rows) == 0 {
		c.Println("no open ports match")
		return 0
	}
	t := [][]string{{"ADDRESS", "INTERFACE", "PROTO", "PORT", "TARGET", "FROM", "ORIGIN"}}
	for _, r := range rows {
		t = append(t, []string{r.Address, r.Interface, r.Proto, r.Port, r.Target, r.From, r.Origin})
	}
	fmt.Fprint(c.Stdout, cli.Table(t))
	c.Println("configured state; the live ruleset is `dmzctl fw show`")
	return 0
}
