// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// SliceRow is one split-ha slice as `dmzctl ha status` shows it (R-SPLIT-8): who owns it, who carries it now, in what state.
type SliceRow struct {
	Name, Owner string
	State       string // the notify script's record for the slice on this node; "" when none yet
	Held        int    // how many of the slice's VIPs are on this node
	VIPs        int    // how many the slice has
	Carried     bool   // this node carries the slice: MASTER, or (no record yet) every VIP held here
	Vips        []string
}

// SliceRows reads the state of every slice of a split-ha model on this node: the notify script's file for each slice, the addresses actually on the host.
func SliceRows(c *cli.Ctx, m *model.Model, addrs map[string]string) []SliceRow {
	var out []SliceRow
	for _, s := range m.Ha.Split.Slices {
		r := SliceRow{Name: s.Name, Owner: s.Owner}
		st, _ := ctlnet.ReadTrim(c, paths.HASliceStatePrefix+s.Name)
		r.State = st
		var vips []string
		for _, v := range s.Lan {
			vips = append(vips, v.Vip.String()+" "+v.Zone)
			r.VIPs++
			if addrs[v.Vip.Addr.String()] != "" {
				r.Held++
			}
		}
		if s.Wan != nil {
			vips = append(vips, s.Wan.String()+" wan")
			r.VIPs++
			if addrs[s.Wan.Addr.String()] != "" {
				r.Held++
			}
		}
		r.Vips = vips
		r.Carried = st == "MASTER" || (st == "" && r.VIPs > 0 && r.Held == r.VIPs)
		out = append(out, r)
	}
	return out
}

// splitStatus prints the slices of a split-ha pair (R-SPLIT-8): per slice its owner, whether this node carries it, and where that differs from the owner.
func splitStatus(c *cli.Ctx, m *model.Model, addrs map[string]string) {
	if b, err := os.ReadFile(c.RP(paths.HAKeyMismatch)); err == nil { // Q-HA-54 A: AL-HA-34
		for _, k := range alerts.KeyMismatchConds(b, time.Now()) {
			c.Printf("KEY MISMATCH  %s (%s)\n", k.Reason, k.ID)
		}
	}
	c.Println("slices")
	for _, r := range SliceRows(c, m, addrs) {
		where := "carried by the peer"
		if r.Carried {
			where = "carried here"
		}
		// R-SPLIT-5 (Q-HA-48): with ha.preempt (the default) the owner takes its slice back after the hold-down; without it failback is manual
		back := "failback is manual"
		if m.Ha.Preempt {
			back = "the owner takes it back 300 s after it is ready"
		}
		note := ""
		switch {
		case r.Carried && r.Owner != m.Ha.Role:
			note = "  (the peer's slice, carried here: " + back + ", R-SPLIT-5)"
		case !r.Carried && r.Owner == m.Ha.Role:
			note = "  (this node's own slice, carried by the peer: " + back + ", R-SPLIT-5)"
		}
		state := r.State
		if state == "" {
			state = "no state yet"
		}
		c.Printf("  %-8s owner %-9s %s (%s)%s\n", r.Name, r.Owner, where, state, note)
		c.Printf("           %s\n", strings.Join(r.Vips, ", "))
	}
}
