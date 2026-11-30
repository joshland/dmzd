// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"sort"
	"time"
)

// DDNSFailure is a dynamic DNS name whose last update failed (AL-DDNS-1, R-DNS-30): the name, the address it should have, and the provider's answer.
type DDNSFailure struct{ Name, IP, Result string }

// DDNSFor is how long a name may keep failing before AL-DDNS-1 fires: three timer runs (every 5 minutes), so a provider's brief outage stays quiet.
const DDNSFor = 15 * time.Minute

// DDNSConds returns AL-DDNS-1 for each failing name (Q-DNS-13: a failed update was only a line in the unit's journal, report-75).
func DDNSConds(fs []DDNSFailure) []Cond {
	sort.Slice(fs, func(i, j int) bool { return fs[i].Name < fs[j].Name })
	var out []Cond
	for _, f := range fs {
		out = append(out, Cond{ID: "AL-DDNS-1", Subject: f.Name, Class: Problem, Severity: "warning", For: DDNSFor, Req: "R-DNS-30",
			Reason: fmt.Sprintf("the dynamic DNS name %s is not updated to %s: %s. Remote users may reach an old address; dmzctl ddns status", f.Name, f.IP, f.Result)})
	}
	return out
}
