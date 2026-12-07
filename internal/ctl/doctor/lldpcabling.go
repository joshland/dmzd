// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/lldp"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// ExecLLDP reads this node's neighbours with `networkctl lldp --json=short` (read-only, R-LINK-15).
func ExecLLDP() ([]lldp.Neighbour, error) {
	out, err := exec.Command("networkctl", "lldp", "--json=short").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("networkctl lldp: %v: %s", err, firstLine(strings.TrimSpace(string(out))))
	}
	return lldp.ParseNetworkctl(out)
}

// PeerLLDPFrom asks the HA peer for the neighbours it hears (GET /v1/lldp, read scope).
func PeerLLDPFrom(root, configPath string) func() ([]lldp.Neighbour, error) {
	return func() ([]lldp.Neighbour, error) {
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var a api.LLDPAnswer
		if err := peer.Do(ctx, "GET", "/v1/lldp", nil, &a); err != nil {
			return nil, err
		}
		return a.Neighbours, nil
	}
}

// checkLLDPNeighbours is R-LINK-16 in the doctor, for a box that receives LLDP on a link. Per link: the neighbour heard (an OK line), or a note that there is
// none (still OK: a device that sends no LLDP leaves the link without a neighbour for good; the engine's AL-LINK-2 says the same after ten minutes). On a pair
// the readings of the two nodes are compared (AL-LINK-3, a warning): crossed cables, or a neighbour on one node only. Nothing is read when no link receives
// LLDP (the default), so a box that never asked for it gets no line.
func checkLLDPNeighbours(env Env, m *model.Model) []Finding {
	links := m.LLDPLinks()
	if len(links) == 0 || env.LLDP == nil {
		return nil
	}
	local, err := env.LLDP()
	if err != nil {
		return []Finding{{Check: "lldp.neighbours", Level: Warn, Text: "LLDP is on for " + strings.Join(links, ", ") + " but the neighbours cannot be read: " + err.Error()}}
	}
	var out []Finding
	for _, l := range links {
		var heard []string
		for _, n := range local {
			if n.Iface == l {
				name := n.SysName
				if name == "" {
					name = n.ChassisID
				}
				heard = append(heard, name+" port "+n.PortID)
			}
		}
		if len(heard) == 0 {
			out = append(out, Finding{Check: "lldp.neighbours", Level: OK, Text: "no LLDP neighbour on " + l + " (the device at the other end sends none, or LLDP is filtered on its port; AL-LINK-2 notes it after 10 minutes)"})
			continue
		}
		out = append(out, Finding{Check: "lldp.neighbours", Level: OK, Text: l + " hears " + strings.Join(heard, ", ")})
	}
	if m.Ha == nil || env.PeerLLDP == nil {
		return out
	}
	peer, err := env.PeerLLDP()
	if err != nil {
		return append(out, Finding{Check: "lldp.pair", Level: Warn, Text: "cannot compare the cabling with the peer: " + err.Error()})
	}
	diffs := lldp.CompareCabling(local, peer, links, "this node", "the peer")
	if len(diffs) == 0 {
		return append(out, Finding{Check: "lldp.pair", Level: OK, Text: "the two nodes hear compatible neighbours on " + strings.Join(links, ", ")})
	}
	for _, d := range diffs {
		out = append(out, Finding{Check: "lldp.pair", Level: Warn, Alert: "AL-LINK-3", Text: d.Text})
	}
	return out
}
