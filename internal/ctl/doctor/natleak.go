// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
)

// NatLeakState is what the nat.leak check reads: the live conntrack entries that leave the WAN without NAT and the guard's counter.
type NatLeakState struct {
	Report  natleak.Report
	Dropped float64 // the nat_leak counter (R-NAT-8); -1 when the loaded ruleset has none
}

// ExecNatLeaks reads the conntrack table (R-NAT-9's selection, read only) and the nat_leak counter of the loaded ruleset.
func ExecNatLeaks(s natleak.Scope) (NatLeakState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := func(ctx context.Context, argv ...string) (string, error) {
		var stderr strings.Builder
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return string(out), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return string(out), nil
	}
	st := NatLeakState{Dropped: -1}
	if out, err := run(ctx, "nft", "-j", "list", "counter", "inet", "dmz", natleak.Counter); err == nil {
		var doc struct {
			Nftables []struct {
				Counter *struct {
					Packets float64 `json:"packets"`
				} `json:"counter"`
			} `json:"nftables"`
		}
		if json.Unmarshal([]byte(out), &doc) == nil {
			for _, e := range doc.Nftables {
				if e.Counter != nil {
					st.Dropped = e.Counter.Packets
				}
			}
		}
	}
	r, err := natleak.Find(ctx, run, s)
	st.Report = r
	return st, err
}

// checkNatLeak is R-NAT-10 in the doctor: a conntrack entry that sends a LAN source out of the WAN without NAT is a defect naming the flows (at most
// natleak.MaxNamed) and the fix (the daemon deletes them itself, R-NAT-9; `dmzctl conn nat-heal` now); packets the guard dropped since the ruleset was
// loaded, with no such entry left, are a warning (AL-NAT-1 was raised; the self-heal did its job, but something created the entries). Nothing on a node
// without a `lan -> wan` NAT rule.
func checkNatLeak(env Env, m *model.Model) []Finding {
	s, ok := natleak.ScopeOf(m)
	if !ok || env.NatLeaks == nil {
		return nil
	}
	st, err := env.NatLeaks(s)
	if err != nil {
		var ee *exec.Error
		if errors.As(err, &ee) {
			return []Finding{{Check: "nat.leak", Level: Warn, Text: "conntrack is not installed: the table is not checked for flows that leave the WAN without NAT"}}
		}
		return []Finding{{Check: "nat.leak", Level: Warn, Text: "the conntrack table cannot be read (" + firstLine(err.Error()) + "): flows without NAT are not checked (run as root)"}}
	}
	if n := len(st.Report.Found); n > 0 {
		return []Finding{{Check: "nat.leak", Level: Defect, Alert: "AL-NAT-1", Text: fmt.Sprintf(
			"%d conntrack entries leave %s with a LAN source and no NAT: %s. Their packets are dropped (R-NAT-8), so these flows are dead until the entry goes: "+
				"dmzd deletes them when the nat_leak counter rises (R-NAT-9); now: dmzctl conn nat-heal (by hand: conntrack -D -s <host> -q <host>)",
			n, s.Wan, st.Report.Names())}}
	}
	if st.Dropped > 0 {
		return []Finding{{Check: "nat.leak", Level: Warn, Alert: "AL-NAT-1", Text: fmt.Sprintf(
			"the guard dropped %.0f packets with a LAN source after NAT since the ruleset was loaded (R-NAT-8); no such entry is left (the self-heal ran). "+
				"See journalctl -t dmz-nat for the flows and report it (report-84)", st.Dropped)}}
	}
	return []Finding{{Check: "nat.leak", Level: OK, Text: "no conntrack entry leaves " + s.Wan + " without NAT"}}
}
