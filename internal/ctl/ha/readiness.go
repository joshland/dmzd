// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// ctStats is what `conntrackd -s` says about the two caches: the internal cache holds this node's own flows, the external cache holds the
// peer's flows replicated to this node (R-HA-27).
type ctStats struct {
	Internal, External, Failed int
}

// parseConntrackd reads the sections of `conntrackd -s`. A number it does not find stays 0.
func parseConntrackd(out string) ctStats {
	var st ctStats
	section := ""
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "cache internal"):
			section = "internal"
		case strings.HasPrefix(l, "cache external"):
			section = "external"
		case strings.HasPrefix(l, "current active connections"):
			n := lastInt(l)
			if section == "external" {
				st.External = n
			} else {
				st.Internal = n
			}
		}
		if i := strings.Index(l, "failed:"); i >= 0 && section != "" {
			st.Failed += lastInt(l[i:])
		}
	}
	return st
}

func lastInt(s string) int {
	f := strings.Fields(strings.NewReplacer(":", " ", "\t", " ").Replace(s))
	for i := len(f) - 1; i >= 0; i-- {
		if n, err := strconv.Atoi(f[i]); err == nil {
			return n
		}
	}
	return 0
}

// readiness is the answer to "would a failover work now?", seen from this node: every reason it would not (R-HA-27). The same checks run in
// both HA modes; the shared WAN adds the guard's own readiness.
func readiness(c *cli.Ctx, m *model.Model, keepalived string, peerUp, maint bool, ct *ctStats, kea string) []string {
	var why []string
	if keepalived != "active" {
		why = append(why, "keepalived is "+keepalived)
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
func printReadiness(c *cli.Ctx, why []string, ct *ctStats) {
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
	}
}
