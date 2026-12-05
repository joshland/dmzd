// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"fmt"
	"os/exec"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// ExecInputChain reads the loaded input chain of table inet dmz (read-only).
func ExecInputChain() (string, error) {
	out, err := exec.Command("nft", "list", "chain", "inet", "dmz", "input").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// checkBGPAdmit is Q-RTG-2 for a node whose gateway.yml may have been edited by hand: every neighbor of `routing.bgp` that is not connect_only must have its admit rule in
// the LOADED input chain, the one the renderer derives from the config (render.BGPAdmitRule). A neighbor without it can only be reached from this side: the one-legged
// session. The config check above already refuses a neighbor that cannot be admitted at all (the validator, R-RTG-5); this reads what is really loaded.
func checkBGPAdmit(env Env, m *model.Model) []Finding {
	if m.Routing == nil || m.Routing.BGP == nil || env.InputChain == nil {
		return nil
	}
	chain, err := env.InputChain()
	if err != nil {
		return []Finding{{Check: "routing.bgp-admit", Level: Warn, Text: "the loaded firewall cannot be read (" + firstLine(err.Error()) + "): the BGP admit rules are not checked (run as root; is nftables loaded?)"}}
	}
	var out []Finding
	for _, n := range m.Routing.BGP.Neighbors {
		check := "routing.bgp-admit " + n.Name
		if n.ConnectOnly {
			out = append(out, Finding{Check: check, Level: OK, Text: fmt.Sprintf("%s (%s) is connect_only: this node opens the session, nothing is admitted inbound", n.Name, n.Address)})
			continue
		}
		dev := m.NeighborDev(n)
		if dev == "" {
			out = append(out, Finding{Check: check, Level: Defect, Alert: "AL-RTG-2",
				Text: fmt.Sprintf("BGP neighbor %s (%s) is on no attached network and names no `via` or `connect_only`: the firewall cannot admit it (run dmzctl validate)", n.Name, n.Address)})
			continue
		}
		want := render.BGPAdmitRule(dev, n.Address)
		if strings.Contains(chain, want) {
			out = append(out, Finding{Check: check, Level: OK, Text: fmt.Sprintf("%s (%s) is admitted on tcp 179 on %s", n.Name, n.Address, dev)})
			continue
		}
		out = append(out, Finding{Check: check, Level: Defect, Alert: "AL-RTG-2",
			Text: fmt.Sprintf("the loaded firewall has no rule admitting tcp 179 from BGP neighbor %s (%s) on %s: the session can only be opened from this side and a neighbor that waits for us never connects (a one-legged session). the configuration was edited, or the ruleset changed by hand, since the last apply: run dmzctl apply", n.Name, n.Address, dev)})
	}
	return out
}
