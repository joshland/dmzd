// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"net/http"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/overview"
)

// OverviewPath is the landing view's data (R-API-27, Q-WEB-15): each zone's traffic, CPU, memory, storage and the conntrack table over the last hour.
const OverviewPath = "/v1/overview"

// OverviewZones are the networks the landing view shows: the WAN, each uplink (named by its interface, R-MWAN-1; report-163), then each LAN
// zone in the document's order, each with its interface. The WAN and the uplinks are the internet side.
func OverviewZones(m *model.Model) []overview.Zone {
	out := []overview.Zone{{Name: "wan", Iface: m.Wan.Name, Internet: true}}
	for _, u := range m.Uplinks {
		out = append(out, overview.Zone{Name: u.Name, Iface: u.Name, Internet: true})
	}
	for _, l := range m.Lans {
		name := l.Zone
		if name == "" {
			name = l.Name
		}
		out = append(out, overview.Zone{Name: name, Iface: l.Name})
	}
	return out
}

// SampleOverview takes one sample of the zones of the document on disk and the host, into s.Overview. A document that does not read leaves the zones
// of the last sample out of this one; the host is still read.
func (s *Service) SampleOverview(r *overview.Reader, now time.Time) {
	if s.Overview == nil {
		return
	}
	var zones []overview.Zone
	if m, err := s.currentModel(); err == nil {
		zones = OverviewZones(m)
	}
	var ifaces []string
	for _, z := range zones {
		ifaces = append(ifaces, z.Iface)
	}
	s.Overview.Add(zones, r.Read(now, ifaces))
}

// WatchOverview samples at once and then every interval until ctx ends (R-API-27).
func (s *Service) WatchOverview(ctx context.Context, r *overview.Reader, every time.Duration) {
	s.SampleOverview(r, time.Now())
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.SampleOverview(r, now)
		}
	}
}

func overviewRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any)) {
	mux.HandleFunc("GET "+OverviewPath, func(w http.ResponseWriter, r *http.Request) { // R-API-27: scope read (needScope's default)
		if s.Overview == nil {
			reply(w, http.StatusServiceUnavailable, map[string]any{"error": "this daemon does not sample the overview"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, s.Overview.View())
	})
}
