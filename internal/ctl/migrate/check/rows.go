// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"sort"
	"strings"
)

// Verdict is what one row says. The order is the order of the report: what needs action first.
type Verdict int

const (
	Conflict Verdict = iota // beside the box in service: gateway.yml would disturb it (Q-MIG-5)
	Differs                 // in the export and in gateway.yml, with another value
	Missing                 // in the export (mapped by the migrator), not in gateway.yml
	NotLive                 // in gateway.yml, not in the running system
	ByHand                  // in the export with no dmzd equivalent: redo it by hand or drop it on purpose
	Review                  // a note of the migrator that only the admin can settle
	Extra                   // in gateway.yml, not in the export: new on dmzd
	OK                      // the same in the export, gateway.yml and the running system
)

var verdictTitle = map[Verdict]string{
	Conflict: "CONFLICT: beside the box in service, this disturbs it",
	Differs:  "DIFFERS: the export and gateway.yml disagree",
	Missing:  "MISSING in gateway.yml",
	NotLive:  "NOT LIVE: in gateway.yml, not in the running system",
	ByHand:   "BY HAND: in the export, not migratable; redo or drop on purpose",
	Review:   "REVIEW: migrator notes to settle",
	Extra:    "EXTRA: in gateway.yml only (new on dmzd)",
	OK:       "OK",
}

var verdictShort = map[Verdict]string{Conflict: "conflict", Differs: "differs", Missing: "missing", NotLive: "not live", ByHand: "by hand", Review: "review", Extra: "extra", OK: "ok"}

// Failing is whether a verdict makes the exit status 1.
func (v Verdict) Failing() bool { return v == Conflict || v == Differs || v == Missing || v == NotLive }

// Row is one item of the report. Sense, YML and Live are the item's value in each source ("" when the source has nothing to say).
type Row struct {
	V                     Verdict
	Area, Key             string
	Sense, YML, Live, Why string
}

// Report is every row, plus what the report was made from.
type Report struct {
	Product, Source, Config, Host string
	LiveChecked                   bool
	Beside                        []string // the zones that put this node beside the box in service (Q-MIG-5); empty: it replaces the box
	Rows                          []Row
}

func (r *Report) add(row Row) { r.Rows = append(r.Rows, row) }

// Count is the number of rows with a verdict.
func (r *Report) Count(v Verdict) int {
	n := 0
	for _, x := range r.Rows {
		if x.V == v {
			n++
		}
	}
	return n
}

// Failing is whether any row fails.
func (r *Report) Failing() bool {
	for _, x := range r.Rows {
		if x.V.Failing() {
			return true
		}
	}
	return false
}

// Text renders the report grouped by verdict, the failing groups first. OK rows are counted, and listed only with verbose.
func (r *Report) Text(verbose bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s -> dmzd difference report\n\n", r.Product)
	live := "not checked (--no-live)"
	if r.LiveChecked {
		live = r.Host
	}
	fmt.Fprintf(&b, "export: %s\nconfig: %s\nlive:   %s\n", r.Source, r.Config, live)
	if len(r.Beside) > 0 {
		fmt.Fprintf(&b, "posture: beside the box in service (parallel): %s\n\n", strings.Join(r.Beside, "; "))
	} else {
		b.WriteString("posture: replaces the box in service (cutover)\n\n")
	}
	var sum []string
	for v := Conflict; v <= OK; v++ {
		sum = append(sum, fmt.Sprintf("%s %d", verdictShort[v], r.Count(v)))
	}
	fmt.Fprintf(&b, "SUMMARY  %s\n", strings.Join(sum, " · "))
	if r.Failing() {
		b.WriteString("RESULT   needs action (exit 1)\n")
	} else {
		b.WriteString("RESULT   no differences (exit 0)\n")
	}
	for v := Conflict; v <= OK; v++ {
		rows := r.of(v)
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s (%d)\n\n", verdictTitle[v], len(rows))
		if v == OK && !verbose {
			b.WriteString("(--verbose lists them)\n")
			continue
		}
		if v == NotLive && !verbose && r.daemonDown() {
			// before the takeover nothing of gateway.yml can be live: the services say why, the rest is one line (field, 2026-12-22: 161 rows)
			var svc []Row
			for _, x := range rows {
				if x.Area == "service" {
					svc = append(svc, x)
				}
			}
			writeRows(&b, svc)
			fmt.Fprintf(&b, "\n(%d more: dmzd is not running on this node yet, so nothing of gateway.yml is live. Run the check again after the takeover; --verbose lists them)\n", len(rows)-len(svc))
			continue
		}
		writeRows(&b, rows)
	}
	return b.String()
}

// daemonDown is whether the live check found dmzd.service not running: every other NOT LIVE row follows from it.
func (r *Report) daemonDown() bool {
	for _, x := range r.Rows {
		if x.Area == "service" && x.Key == "dmzd.service" && x.V == NotLive {
			return true
		}
	}
	return false
}

func (r *Report) of(v Verdict) []Row {
	var out []Row
	for _, x := range r.Rows {
		if x.V == v {
			out = append(out, x)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return areaRank(out[i].Area) < areaRank(out[j].Area) })
	return out
}

// areaOrder is the order of the areas within a group, as an admin walks a box: addresses, then services, then policy.
var areaOrder = []string{"service", "wan", "zone", "ha", "route", "dhcp", "dns", "port forward", "snat", "firewall", "bgp", "filter rule"}

func areaRank(a string) int {
	for i, x := range areaOrder {
		if x == a {
			return i
		}
	}
	return len(areaOrder)
}

// writeRows writes one line per row, the area and key in aligned columns, the values after them.
func writeRows(b *strings.Builder, rows []Row) {
	wa, wk := 0, 0
	for _, x := range rows {
		wa, wk = max(wa, len(x.Area)), max(wk, len(x.Key))
	}
	for _, x := range rows {
		var vals []string
		if x.Sense != "" {
			vals = append(vals, "sense: "+x.Sense)
		}
		if x.YML != "" {
			vals = append(vals, "yml: "+x.YML)
		}
		if x.Live != "" {
			vals = append(vals, "live: "+x.Live)
		}
		line := fmt.Sprintf("%-*s  %-*s  %s", wa, x.Area, wk, x.Key, strings.Join(vals, " | "))
		b.WriteString(strings.TrimRight(line, " ") + "\n")
		if x.Why != "" {
			fmt.Fprintf(b, "%*s  -> %s\n", wa+wk+2, "", x.Why)
		}
	}
}
