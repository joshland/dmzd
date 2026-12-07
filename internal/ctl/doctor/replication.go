// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ctstat"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// errNoPeerLink is what Replication returns for a node with no link to its peer's API (admin.peer): nothing to compare, nothing to report.
var errNoPeerLink = errors.New("no link to the peer's API")

// checkReplication is R-HA-36 in the doctor: the standby's external conntrackd cache against the active node's internal cache, whichever of the two this
// node is (report-81: a standby whose conntrackd restarted without a resync held 146 of about 700 flows, and a failover dropped the idle ones). A warning,
// with the fix; OK with the counts otherwise; nothing on a node that is neither MASTER nor BACKUP or has no link to its peer's API.
func checkReplication(env Env, m *model.Model) []Finding {
	if env.Replication == nil {
		return nil
	}
	b, _ := os.ReadFile(paths.RP(env.Root, paths.HAStateFile))
	state := strings.TrimSpace(string(b))
	if state != "MASTER" && state != "BACKUP" {
		return nil
	}
	local, peer, err := env.Replication(m)
	if errors.Is(err, errNoPeerLink) {
		return nil
	}
	if err != nil {
		return []Finding{{Check: "ha.replication", Level: Warn, Text: "cannot compare the conntrackd caches with the peer: " + err.Error()}}
	}
	standby, active := peer.Stats().Held(), local.Internal
	if state == "BACKUP" {
		standby, active = local.Held(), peer.Internal
	}
	if short, why := ctstat.Short(standby, active); short {
		return []Finding{{Check: "ha.replication", Level: Warn, Text: why + "; " + ctstat.Fix}}
	}
	return []Finding{{Check: "ha.replication", Level: OK, Text: fmt.Sprintf("the standby holds %d of the active node's %d flows", standby, active)}}
}

// ReplicationFrom reads this node's conntrackd counts and the peer's (GET /v1/ha/pair-facts) for checkReplication.
func ReplicationFrom(root, configPath string) func(*model.Model) (ctstat.Stats, *api.ConntrackCounts, error) {
	return func(m *model.Model) (ctstat.Stats, *api.ConntrackCounts, error) {
		if m.Admin == nil || m.Admin.PeerAPI == nil {
			return ctstat.Stats{}, nil, errNoPeerLink
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r := apply.OSRunner{}.Run(ctx, apply.Cmd{Argv: []string{"conntrackd", "-C", paths.ConntrackdConf, "-s"}})
		if !r.OK() {
			return ctstat.Stats{}, nil, errors.New("conntrackd does not answer on this node")
		}
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return ctstat.Stats{}, nil, err
		}
		var f api.PairFactsJSON
		if err := peer.Do(ctx, "GET", "/v1/ha/pair-facts", nil, &f); err != nil {
			return ctstat.Stats{}, nil, err
		}
		if f.Conntrack == nil {
			return ctstat.Stats{}, nil, errors.New("the peer does not report its conntrackd counts (a release from before R-HA-36, or its conntrackd does not answer)")
		}
		st := ctstat.Parse(r.Stdout)
		st.Kernel = ctstat.ReadKernel(root)
		return st, f.Conntrack, nil
	}
}
