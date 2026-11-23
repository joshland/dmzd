// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"fmt"
	"math"
	"os/exec"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// AlertTimeUnsynced is the id of the clock-unsynchronised finding (docs/admin/ALERT-CATALOGUE.md, R-TIME-13).
const AlertTimeUnsynced = "AL-TIME-1"

// timeOffsetWarn is the system time offset (seconds) above which the doctor warns: chrony steps or slews a smaller one by itself.
const timeOffsetWarn = 0.5

// localRefID is chrony's reference id when it is serving its own clock (`local` / orphan mode): 127.127.1.1.
const localRefID = "7F7F0101"

// Chronyc runs `chronyc <args>` and returns its standard output (Env.Chronyc; nil skips the time check).
type Chronyc func(args ...string) (string, error)

// ExecChronyc is the real chronyc (talks to chronyd over its local socket; read-only commands only).
func ExecChronyc(args ...string) (string, error) {
	out, err := exec.Command("chronyc", args...).Output()
	return string(out), err
}

// checkTime is R-TIME-13: the host's clock is synchronised to a real source. Read-only: `chronyc -c tracking` (and `-c sources` for the text). Schema 2 only: a
// schema 1 document has no time service of dmzd's.
func checkTime(env Env, m *model.Model) []Finding {
	if env.Chronyc == nil || m.Time == nil {
		return nil
	}
	tr, err := env.Chronyc("-c", "tracking")
	if err != nil {
		return []Finding{{Check: "time.chrony", Level: Warn, Text: "chronyc cannot reach chronyd (" + firstLine(err.Error()) + "): is chronyd.service running? (R-TIME-3)"}}
	}
	return timeFindings(tr, sourcesSummary(env))
}

func firstLine(s string) string { l, _, _ := strings.Cut(strings.TrimSpace(s), "\n"); return l }

// sourcesSummary is "n of m sources reachable" from `chronyc -c sources`; "" when it cannot be read.
func sourcesSummary(env Env) string {
	out, err := env.Chronyc("-c", "sources")
	if err != nil {
		return ""
	}
	total, reach := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(line, ",")
		if len(f) < 6 {
			continue
		}
		total++
		if r, err := strconv.Atoi(f[5]); err == nil && r != 0 { // reach is the octal register of the last eight polls, as a decimal string of its digits
			reach++
		}
	}
	if total == 0 {
		return "no sources configured"
	}
	return fmt.Sprintf("%d of %d sources answered", reach, total)
}

// timeFindings reads one `chronyc -c tracking` line (fields: refid, name, stratum, ref time, system time offset, ... leap status at index 13).
func timeFindings(tracking, sources string) []Finding {
	f := strings.Split(strings.TrimSpace(tracking), ",")
	if len(f) < 14 {
		return []Finding{{Check: "time.chrony", Level: Warn, Text: "chronyc tracking gave an unreadable answer: " + firstLine(tracking)}}
	}
	if sources != "" {
		sources = " (" + sources + ")"
	}
	stratum, _ := strconv.Atoi(f[2])
	off, _ := strconv.ParseFloat(f[4], 64)
	switch {
	case strings.EqualFold(f[13], "Not synchronised") || stratum == 0:
		return []Finding{{Check: "time.sync", Level: Defect, Alert: AlertTimeUnsynced,
			Text: "the clock is not synchronised to any source" + sources + ": check time.servers, the route to them, and on a shared-WAN standby the active node"}}
	case strings.EqualFold(f[0], localRefID):
		return []Finding{{Check: "time.sync", Level: Defect, Alert: AlertTimeUnsynced,
			Text: "chrony serves its own clock (the orphan fallback), no real source is reachable" + sources + ": the LAN is consistent but the time may be wrong"}}
	case math.Abs(off) > timeOffsetWarn:
		return []Finding{{Check: "time.sync", Level: Warn, Text: fmt.Sprintf("synchronised (stratum %d) but the system clock is %.3f s off chrony's estimate%s", stratum, off, sources)}}
	}
	if strings.HasPrefix(sources, " (0 of ") { // chrony keeps its last synchronisation for a long while after its sources go: say so, it is no AL-TIME-1 yet
		return []Finding{{Check: "time.sync", Level: Warn, Text: fmt.Sprintf("synchronised (stratum %d) but no source answers%s: the clock is free-running until one is back (check time.servers and the route to them)", stratum, sources)}}
	}
	return []Finding{{Check: "time.sync", Level: OK, Text: fmt.Sprintf("synchronised to %s, stratum %d, offset %.6f s%s", f[1], stratum, off, sources)}}
}
