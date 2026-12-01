// SPDX-License-Identifier: GPL-2.0-only

package status

import (
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/lldp"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// lldpSpec is `dmzctl status lldp` (R-LINK-15): the neighbours systemd-networkd has heard, read-only. networkctl needs no more privilege than the
// user already has, so the command declares none (Q-LINK-1 option C: no package and no agent of dmzd).
func lldpSpec() *cli.Spec {
	return &cli.Spec{Name: "lldp", Root: cli.RootNone, Help: "the neighbours networkd hears by LLDP: switch, port, capabilities (read only)",
		Desc: "dmzctl status lldp: runs `networkctl lldp --json=short` and prints one line per neighbour, the dmzd links first.\n" +
			"LLDP is received only on a link whose .network file has LLDP= set; with none, the command says so.\n",
		Run: runLLDP}
}

const noLLDP = "LLDP is not enabled on any link (networkd LLDP= is off)"

func runLLDP(c *cli.Ctx, a *cli.Args) int {
	out, err := c.Exec(10*time.Second, "networkctl", "lldp", "--json=short")
	if err != nil {
		c.Fail(err)
		return 1
	}
	ns, err := lldp.ParseNetworkctl([]byte(out))
	if err != nil {
		c.Failf("networkctl lldp: %s", err)
		return 1
	}
	if len(ns) == 0 {
		c.Println(noLLDP)
		return 0
	}
	var links []string
	if m, err := LoadModel(c.ConfigPath(a)); err == nil {
		links = linkNames(m)
	}
	for _, l := range lldp.Lines(ns, links) {
		c.Println(l)
	}
	return 0
}

// linkNames are the NICs dmzd names, so their lines come first (R-LINK-13).
func linkNames(m *model.Model) []string {
	var out []string
	for _, l := range m.Links {
		out = append(out, l.Name)
	}
	return out
}
