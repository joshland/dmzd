// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
)

// listSAs reads charon's SAs over VICI; the tests replace it (R-IPSEC-16).
var listSAs = func(c *cli.Ctx) ([]vici.SA, error) { return vici.ListSAs(vici.Find(c.Root()), 3*time.Second) }

// ipsecHeader is the header of the IPsec table of `dmzctl vpn status` (R-IPSEC-16).
var ipsecHeader = []string{"NS", "TUNNEL", "PEER", "STATE", "IKE SA", "CHILD SA", "PROPOSAL", "IN", "OUT", "REKEY", "HOLDER"}

// ipsecRows is one row per IPsec tunnel of the namespaces selected by ns (all when empty): the state (up, connecting, down), the IKE and child SA ages, the
// negotiated proposal, bytes in and out, when the child SA was last (re)keyed and, on an HA node, which node holds the SAs (R-IPSEC-16).
func ipsecRows(c *cli.Ctx, m *model.Model, ns string) [][]string {
	var tunnels []*model.Tunnel
	for _, n := range m.Namespaces {
		if ns == "" || n.Name == ns {
			tunnels = append(tunnels, n.IPsec...)
		}
	}
	if len(tunnels) == 0 {
		return nil
	}
	sas, err := listSAs(c)
	rows := [][]string{ipsecHeader}
	for _, t := range tunnels {
		row := []string{t.Namespace, t.Name, t.IPsec.Peer}
		if err != nil {
			rows = append(rows, append(row, "n/a (charon not reachable: "+shorten(err.Error())+")", "-", "-", "-", "-", "-", "-", holder(m, false)))
			continue
		}
		state, sa, ch := vici.State(sas, t.Name)
		switch {
		case ch != nil:
			rows = append(rows, append(row, state, age(sa.EstablishedSeconds), age(ch.InstallSeconds), ch.ESPProposal()+" / "+sa.IKEProposal(),
				cli.HumanBytes(ch.BytesIn), cli.HumanBytes(ch.BytesOut), age(ch.InstallSeconds)+" ago", holder(m, true)))
		case sa != nil:
			rows = append(rows, append(row, state, age(sa.EstablishedSeconds), "-", sa.IKEProposal(), "-", "-", "-", holder(m, true)))
		default:
			rows = append(rows, append(row, state, "-", "-", "-", "-", "-", "-", holder(m, false)))
		}
	}
	return rows
}

func age(sec int64) string { return cli.HumanAge(sec) }

func shorten(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// holder says which node has the SAs: without HA this node; on a pair the node that has them up says "this node", the other "the peer (or none)".
func holder(m *model.Model, here bool) string {
	switch {
	case here:
		return "this node"
	case m.Ha == nil:
		return "-"
	default:
		return "the peer or none"
	}
}

func printIPsec(c *cli.Ctx, m *model.Model, ns string) {
	if rows := ipsecRows(c, m, ns); rows != nil {
		c.Printf("\nIPsec (route-based, strongSwan)\n%s", cli.Table(rows))
	}
}
