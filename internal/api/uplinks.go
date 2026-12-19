// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"net/http"
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwansel"
)

// UplinksPath is the multi-WAN members and the selector's view of them (R-MWAN-8), read by `dmzctl status uplinks`.
const UplinksPath = "/v1/uplinks"

// UplinkTargets are the multi-WAN members of the configuration on disk (multiwan.md section 3); nil without uplinks or without a valid document.
func (s *Service) UplinkTargets() []mwansel.Target {
	m, err := s.currentModel()
	if err != nil {
		return nil
	}
	return mwansel.Targets(m)
}

// uplinkStatus is the selector's snapshot; nil without a selector or without members.
func (s *Service) uplinkStatus() ([]mwansel.Status, int) {
	if s.Uplinks == nil {
		return nil, 0
	}
	return s.Uplinks.Status()
}

// multiWANSamples are the R-MWAN-8 metrics: per member up, active and the last round trip, and the number of switches since the start.
func (s *Service) multiWANSamples() []metrics.Sample {
	st, switches := s.uplinkStatus()
	if len(st) == 0 {
		return nil
	}
	b := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	var out []metrics.Sample
	for _, u := range st {
		l := []metrics.Label{{K: "uplink", V: u.Name}, {K: "tier", V: strconv.Itoa(u.Tier)}}
		out = append(out,
			metrics.Sample{Name: "dmz_uplink_up", Labels: l, Value: b(u.State == mwan.Up)},
			metrics.Sample{Name: "dmz_uplink_active", Labels: l, Value: b(u.Active)},
			metrics.Sample{Name: "dmz_uplink_rtt_seconds", Labels: l, Value: u.RTT.Seconds()})
	}
	return append(out, metrics.Sample{Name: "dmz_uplink_switches_total", Value: float64(switches)})
}

// multiWANRule raises AL-MWAN-1, AL-MWAN-2 and AL-MWAN-3 from the selector's states (R-MWAN-8).
func (s *Service) multiWANRule() alerts.Rule {
	return func(_, _ *metrics.Snapshot) []alerts.Cond {
		st, _ := s.uplinkStatus()
		us := make([]alerts.Uplink, len(st))
		for i, u := range st {
			us[i] = alerts.Uplink{Name: u.Name, Index: u.Index, Tier: u.Tier, Down: u.State == mwan.Down, Active: u.Active}
		}
		return alerts.MultiWANConds(us)
	}
}

func uplinkRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any)) {
	mux.HandleFunc("GET "+UplinksPath, func(w http.ResponseWriter, r *http.Request) { // R-MWAN-8: scope read
		st, switches := s.uplinkStatus()
		if st == nil {
			st = []mwansel.Status{}
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, map[string]any{"uplinks": st, "switches": switches})
	})
}
