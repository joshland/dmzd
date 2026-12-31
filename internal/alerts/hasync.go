// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"sort"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// DriftHold is how long a difference between the nodes' shared sections must last before it is an alarm: a push in progress makes the nodes differ for a moment (AL-HA-15).
const DriftHold = 3 * time.Minute

// SyncFail is the last result of a failed sync attempt as the alert engine needs it (the state file of internal/api, Q-HA-12).
type SyncFail struct {
	Kind    string // push, keys
	Cause   string // unreachable, pin, token, off, refused, rolled-back, unknown
	Message string // the clear message
}

// HADriftConds returns AL-HA-15 for each shared section whose digest differs between this node and the HA peer (Q-HA-12: the configuration drift alarm; the zone keys have their own
// AL-HA-14 in `dmzctl doctor`). local and peer map section names to a digest. A peer that cannot be asked gives no condition (the doctor warns). With sync switched off on this
// node the difference is intended and raises nothing. While the two nodes run different dmzd builds (versionsDiffer, R-HA-31, Q-HA-19) a rolling upgrade is in progress and the
// difference is expected: nothing is raised until the builds agree again.
// R-ALERT-5: AL-HA-15
func HADriftConds(local, peer map[string]string, peerErr error, syncOff, versionsDiffer bool) []Cond {
	if peerErr != nil || syncOff || versionsDiffer {
		return nil
	}
	names := make([]string, 0, len(local))
	for n := range local {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Cond
	for _, n := range names {
		if local[n] != peer[n] {
			out = append(out, Cond{ID: "AL-HA-15", Subject: n, Class: Problem, Severity: "warning", For: DriftHold, Req: "Q-HA-12",
				Reason: "the shared section " + n + " differs from the HA peer's: push the sync from the node that is right (normally the primary: `dmzctl ha sync push` there), or switch sync off (`dmzctl ha sync off`) if the difference is a stepped migration"})
		}
	}
	return out
}

// SyncFailConds returns AL-HA-16 for each kind of sync whose last attempt failed: the node could not transmit what it expects the peer to accept. The message is the clear one
// the failure was recorded with. With sync switched off on this node nothing is raised.
// R-ALERT-5: AL-HA-16
func SyncFailConds(fails []SyncFail, syncOff bool) []Cond {
	if syncOff {
		return nil
	}
	var out []Cond
	for _, f := range fails {
		out = append(out, Cond{ID: "AL-HA-16", Subject: f.Kind, Class: Problem, Severity: "warning", Req: "Q-HA-12", Reason: f.Message})
	}
	return out
}

// PairSkewConds returns AL-HA-16 (subject "version") when the peer's pair protocol version is outside this node's window (R-HA-31, Q-HA-19): sync and coordinated apply are refused
// until the older node is upgraded. Raised at once; with sync switched off nothing is raised.
func PairSkewConds(local, peer int, syncOff bool) []Cond {
	if syncOff {
		return nil
	}
	err := pairing.CheckWindow(local, peer)
	if err == nil {
		return nil
	}
	return []Cond{{ID: "AL-HA-16", Subject: "version", Class: Problem, Severity: "warning", Req: "R-HA-31", Reason: err.Error()}}
}

// SchemaSkewConds returns AL-HA-16 (subject "schema") while the two nodes' configurations are at different schema numbers (R-CFG-68, Q-CFG-19): the
// sync is paused until the lower one is migrated. skew is the refusal (nil: the same schema); with sync switched off nothing is raised.
func SchemaSkewConds(skew error, syncOff bool) []Cond {
	if skew == nil || syncOff {
		return nil
	}
	return []Cond{{ID: "AL-HA-16", Subject: "schema", Class: Problem, Severity: "warning", Req: "R-CFG-68", Reason: skew.Error()}}
}

// SyncBlockLongConds returns AL-HA-32 (info) for each blocked sync category, or the `sync off` switch, that has stood longer than limit (R-HA-57,
// Q-HA-56): a block made for an upgrade or a migration must not be forgotten. since is when each was first seen; reason is the configured one.
func SyncBlockLongConds(since map[string]time.Time, reason string, now time.Time, limit time.Duration) []Cond {
	names := make([]string, 0, len(since))
	for n := range since {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Cond
	for _, n := range names {
		t := since[n]
		if t.IsZero() || now.Sub(t) <= limit {
			continue
		}
		why := ""
		if reason != "" {
			why = " (" + reason + ")"
		}
		out = append(out, Cond{ID: "AL-HA-32", Subject: n, Class: Problem, Severity: "info", Req: "R-HA-57",
			Reason: fmt.Sprintf("sync of %s to and from the HA peer has been blocked for %d days%s: when the upgrade or migration is done, remove it from sync.block in dmzd.yml (or `dmzctl ha sync on`) and push from the node that is right", n, int(now.Sub(t).Hours()/24), why)})
	}
	return out
}

// MaintenanceLimit is how long `ha maintenance on` may stay on before AL-HA-17 (R-CLI-39). dmzd never switches maintenance off by itself.
const MaintenanceLimit = 4 * time.Hour

// MaintenanceLongConds returns AL-HA-17 when maintenance has been on since `since` for longer than limit. An unknown start raises nothing.
func MaintenanceLongConds(on bool, since, now time.Time, limit time.Duration) []Cond {
	if !on || since.IsZero() || now.Sub(since) <= limit {
		return nil
	}
	age := now.Sub(since).Round(time.Hour)
	return []Cond{{ID: "AL-HA-17", Subject: "maintenance", Class: Problem, Severity: "warning", Req: "R-CLI-39",
		Reason: fmt.Sprintf("maintenance has been on for %s: this node is demoted and carries no traffic; `dmzctl ha maintenance off` ends it", age)}}
}
