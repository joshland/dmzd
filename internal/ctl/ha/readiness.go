// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ctstat"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// ctStats is what `conntrackd -s` says about the two caches (R-HA-27): the internal cache holds this node's own flows, the external cache holds the
// peer's flows replicated to this node.
type ctStats = ctstat.Stats

// parseConntrackd reads the sections of `conntrackd -s`. A number it does not find stays 0.
func parseConntrackd(out string) ctStats { return ctstat.Parse(out) }

// PeerConntrack reads the peer's conntrackd counts from its GET /v1/ha/pair-facts answer (R-HA-36); tests replace it. linked is false when this node has no
// link to its peer's API (admin.peer): then nothing is compared and nothing is said.
var PeerConntrack = func(c *cli.Ctx, m *model.Model) (counts *api.ConntrackCounts, linked bool, err error) {
	if m.Admin == nil || m.Admin.PeerAPI == nil {
		return nil, false, nil
	}
	peer, err := api.PeerFromConfig(c.Root(), c.ConfigPath(nil))
	if err != nil {
		return nil, true, err
	}
	ctx, cancel := context.WithTimeout(c.Ctx, 5*time.Second)
	defer cancel()
	var f api.PairFactsJSON
	if err := peer.Do(ctx, "GET", "/v1/ha/pair-facts", nil, &f); err != nil {
		return nil, true, err
	}
	if f.Conntrack == nil {
		return nil, true, errors.New("the peer does not report its conntrackd counts (a release from before R-HA-36, or its conntrackd does not answer)")
	}
	return f.Conntrack, true, nil
}

// replication is the pair comparison of R-HA-36: the line printed under the counts, and the readiness reason when the standby holds too few flows.
type replication struct{ line, why string }

// compareReplication compares the standby's external cache with the active node's internal cache, whichever of the two this node is. Only MASTER and
// BACKUP are compared: in any other state this node is neither the active node nor a standby that could take over.
func compareReplication(c *cli.Ctx, m *model.Model, state string, ct *ctStats) replication {
	if ct == nil || (state != "MASTER" && state != "BACKUP") {
		return replication{}
	}
	peer, linked, err := PeerConntrack(c, m)
	if !linked {
		return replication{}
	}
	if err != nil {
		return replication{line: "  pair       cannot compare with the peer: " + err.Error()}
	}
	standby, active := peer.Stats().Held(), ct.Internal
	if state == "BACKUP" {
		standby, active = ct.Held(), peer.Internal
	}
	r := replication{line: fmt.Sprintf("  pair       the standby holds %d of the active node's %d flows", standby, active)}
	if short, why := ctstat.Short(standby, active); short {
		r.why = why + "; " + ctstat.Fix
	}
	return r
}

// readiness is the answer to "would a failover work now?", seen from this node: every reason it would not (R-HA-27). The same checks run in
// both HA modes; the shared WAN adds the guard's own readiness.
func readiness(c *cli.Ctx, m *model.Model, keepalived string, peerUp, maint bool, ct *ctStats, kea string, repl replication) []string {
	var why []string
	if keepalived != "active" {
		if m.SplitLive() { // R-SPLIT-11: the elector is the guard
			why = append(why, "the elector (dmz-ha-guard) is "+keepalived)
		} else {
			why = append(why, "keepalived is "+keepalived)
		}
	}
	if !peerUp {
		why = append(why, "the peer is not reachable on "+m.Ha.Link.Name)
	}
	if maint {
		why = append(why, "maintenance is on for this node")
	}
	if h, err := api.ReadSyncHold(c.Root()); err == nil && h.Off {
		why = append(why, "sync is switched off on this node")
	}
	if res, err := api.ReadSyncResults(c.Root()); err == nil {
		kinds := make([]string, 0, len(res))
		for k, r := range res {
			if !r.OK {
				kinds = append(kinds, k)
			}
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			why = append(why, "the last sync of "+k+" failed ("+res[k].Cause+"): the nodes may differ")
		}
	}
	if ct == nil {
		why = append(why, "conntrackd is not available: flows would not survive")
	} else if ct.Failed > 0 {
		why = append(why, "conntrackd reports "+strconv.Itoa(ct.Failed)+" failed cache operations")
	}
	if repl.why != "" { // R-HA-36
		why = append(why, repl.why)
	}
	if kea != "" && kea != "active" {
		why = append(why, "kea-dhcp4 is "+kea)
	}
	if m.Ha.Shared != nil {
		if g := ReadGuard(c); g != nil && !g.Ready {
			why = append(why, "the guard is not ready ("+g.Reason+")")
		}
	}
	return why
}

// printReadiness prints the failover line, and the replication counts it rests on.
func printReadiness(c *cli.Ctx, why []string, ct *ctStats, repl replication) {
	if len(why) == 0 {
		c.Println("failover     ready")
	} else {
		c.Println("failover     NOT ready")
		for _, w := range why {
			c.Printf("  - %s\n", w)
		}
	}
	if ct != nil {
		c.Printf("replication  internal %d, external %d, failed %d\n", ct.Internal, ct.External, ct.Failed)
		if repl.line != "" {
			c.Println(repl.line)
		}
	}
}
