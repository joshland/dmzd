// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"encoding/json"
	"os"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// guardPhases are the phases of the HA guard's state machine (spec 11.4); the current one is 1.
var guardPhases = []string{"listen", "wait_primary", "wait_witness", "link_down", "sync", "ready", "takeback", "yield"}

// guardStatus is the part of the guard's status file (/run/dmz/ha.guard, spec 11.10.3) the exporter reads.
type guardStatus struct {
	Phase      string  `json:"phase"`
	Hold       bool    `json:"hold"`
	Ready      bool    `json:"ready"`
	Mode       string  `json:"mode"`
	Delay      float64 `json:"delay"`
	Takebacks  float64 `json:"takebacks"`
	Failed     float64 `json:"failed"`
	Blocked    *string `json:"blocked"`
	Time       float64 `json:"time"`
	WanPresent bool    `json:"wan_present"`
	Holder     string  `json:"holder"`
	LLPaths    []struct {
		Interface string   `json:"interface"`
		Up        bool     `json:"up"`
		LastSeen  *float64 `json:"last_seen"`
		Drops     float64  `json:"drops"`
		Pin       string   `json:"pin"`
	} `json:"ll_paths"`
	Damping *struct {
		Paths []struct {
			Path     string  `json:"path"`
			Class    string  `json:"class"`
			Raw      bool    `json:"raw"`
			Damped   bool    `json:"damped"` // the damped state: up as the decision layer trusts it (ha-guard contract)
			Flapping bool    `json:"flapping"`
			Penalty  float64 `json:"penalty"`
		} `json:"paths"`
		Rolerate struct {
			Changes float64 `json:"changes"`
			Tripped bool    `json:"tripped"`
		} `json:"rolerate"`
		Alarms []struct {
			ID       string `json:"id"`
			Subject  string `json:"subject"`
			Operator bool   `json:"operator"`
		} `json:"alarms"`
	} `json:"damping"`
	Clock *struct {
		Offset float64 `json:"offset"`
	} `json:"clock"`
	Lease *struct {
		Expires float64 `json:"expires"`
	} `json:"lease"`
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// haGuard exports the HA guard's status file (R-HA-*, owner 2026-10-30: "the HA guard is super important"): whether it runs (the file is fresh), its phase, readiness, the takeback
// counters and the backoff, the WAN it holds, the heartbeat paths, the flap damping and the role-change limiter, the peer's clock offset, the lease. The alarms the guard
// raises (AL-HA-25, -30, -31) are exported as dmz_ha_guard_alarm so the alert engine and Prometheus see what the doctor sees. A box without a guard file exports
// nothing of this (no HA): dmz_ha_guard_up is only written when the file exists.
func (s *Source) haGuard(now time.Time, add func(string, float64, ...string)) {
	b, err := os.ReadFile(s.path(paths.HAGuardFile))
	if err != nil {
		return
	}
	var g guardStatus
	if json.Unmarshal(b, &g) != nil {
		add("dmz_ha_guard_up", 0)
		return
	}
	age := now.Sub(time.Unix(int64(g.Time), 0)).Seconds()
	add("dmz_ha_guard_status_age_seconds", age)
	add("dmz_ha_guard_up", b2f(age < 30)) // the guard rewrites the file every tick: an old one is a guard that stopped
	for _, p := range guardPhases {
		add("dmz_ha_guard_phase", b2f(g.Phase == p), "phase", p)
	}
	add("dmz_ha_guard_ready", b2f(g.Ready))
	add("dmz_ha_guard_hold", b2f(g.Hold))
	add("dmz_ha_guard_takeback_blocked", b2f(g.Blocked != nil))
	add("dmz_ha_guard_takebacks", g.Takebacks)
	add("dmz_ha_guard_takeback_failed", g.Failed)
	add("dmz_ha_guard_delay_seconds", g.Delay)
	add("dmz_ha_wan_present", b2f(g.WanPresent))
	if g.Holder != "" {
		add("dmz_ha_wan_holder", 1, "holder", g.Holder)
	}
	for _, p := range g.LLPaths {
		add("dmz_ha_guard_path_up", b2f(p.Up), "interface", p.Interface)
		add("dmz_ha_guard_path_drops", p.Drops, "interface", p.Interface)
		if p.LastSeen != nil {
			add("dmz_ha_guard_path_last_seen_seconds", now.Sub(time.Unix(int64(*p.LastSeen), 0)).Seconds(), "interface", p.Interface)
		}
	}
	if g.Damping != nil {
		for _, p := range g.Damping.Paths {
			add("dmz_ha_path_flapping", b2f(p.Flapping), "path", p.Path, "class", p.Class)
			// R-HA-25 (report-85): 1 when damping holds an up path not-up for decisions, the meaning the help gives; the status
			// file's `damped` is the damped state (true = trusted up), so a healthy path is 0 and a down path is 0 (down is never delayed).
			add("dmz_ha_path_damped", b2f(p.Raw && !p.Damped), "path", p.Path, "class", p.Class)
			add("dmz_ha_path_penalty", p.Penalty, "path", p.Path, "class", p.Class)
		}
		add("dmz_ha_rolerate_changes", g.Damping.Rolerate.Changes)
		add("dmz_ha_rolerate_tripped", b2f(g.Damping.Rolerate.Tripped))
		for _, a := range g.Damping.Alarms {
			if a.Operator { // Q-HA-41: the alarm was raised only by role changes that followed an operator's action
				add("dmz_ha_guard_alarm", 1, "id", a.ID, "subject", a.Subject, "operator", "1")
			} else {
				add("dmz_ha_guard_alarm", 1, "id", a.ID, "subject", a.Subject)
			}
		}
	}
	if g.Clock != nil {
		add("dmz_ha_peer_clock_offset_seconds", g.Clock.Offset)
	}
	if g.Lease != nil {
		add("dmz_ha_lease_seconds_left", float64(int64(g.Lease.Expires))-float64(now.Unix()))
	}
}
