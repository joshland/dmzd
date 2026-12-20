// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"net/http"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnstatus"
)

// VPNStatusPath is the live state of the VPN tunnels (R-API-38): WireGuard peers and IPsec SAs, for the page's VPN views.
const VPNStatusPath = "/v1/vpn/status"

// listSAs reads charon's SAs: s.ListSAs when set (tests, the demo), else over VICI at the box's socket (R-IPSEC-16).
func (s *Service) listSAs() ([]vici.SA, error) {
	if s.ListSAs != nil {
		return s.ListSAs()
	}
	return vici.ListSAs(vici.Find(s.Root), 3*time.Second)
}

// VPNStatus is GET /v1/vpn/status: every tunnel of the document on disk with what the box sees of it now (R-API-38).
func (s *Service) VPNStatus(ctx context.Context) (*vpnstatus.View, error) {
	m, err := s.currentModel()
	if err != nil {
		return nil, err
	}
	v := vpnstatus.Read(ctx, m, s.statusRunner(), s.listSAs, time.Now())
	return &v, nil
}

func vpnStatusRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any)) {
	mux.HandleFunc("GET "+VPNStatusPath, func(w http.ResponseWriter, r *http.Request) { // R-API-38: scope read (needScope's default)
		v, err := s.VPNStatus(r.Context())
		if err != nil {
			reply(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, v)
	})
}
