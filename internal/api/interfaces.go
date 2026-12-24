// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// InterfacesPath is the Node tab's read of the node's interfaces (R-API-29, Q-WEB-16), from `ip -j addr show`.
const InterfacesPath = "/v1/interfaces"

// InterfaceView is one interface of the node.
type InterfaceView struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	State     string   `json:"state"` // the kernel's operstate, lower case: up, down, unknown
	MTU       int      `json:"mtu,omitempty"`
	Addresses []string `json:"addresses"` // CIDR, IPv4 then IPv6 as the kernel lists them
	Role      string   `json:"role,omitempty"`
}

type ipAddr struct {
	Ifname    string `json:"ifname"`
	Address   string `json:"address"`
	Operstate string `json:"operstate"`
	MTU       int    `json:"mtu"`
	LinkType  string `json:"link_type"`
	AddrInfo  []struct {
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
	} `json:"addr_info"`
}

// interfaceRoles names what the document makes of each interface: the WAN, a zone (Q-WEB-20 point 1), an uplink with its tier (R-MWAN-1), a
// plain interface (R-NET-17), the HA link (report-164), and with a shared WAN the physical underlay the active node's WAN macvlan sits on (R-CFG-38).
func interfaceRoles(m *model.Model) map[string]string {
	r := map[string]string{}
	if m.Wan.Name != "" {
		r[m.Wan.Name] = "WAN"
	}
	if m.Ha != nil && m.Ha.Shared != nil && m.Ha.Shared.Underlay != "" {
		r[m.Ha.Shared.Underlay] = "WAN underlay"
	}
	for _, l := range m.Lans {
		z := l.Zone
		if z == "" {
			z = l.Name
		}
		r[l.Name] = "zone " + z
	}
	for _, u := range m.Uplinks {
		r[u.Name] = fmt.Sprintf("uplink, tier %d", u.Tier)
	}
	for _, it := range m.Interfaces {
		r[it.Name] = "interface"
	}
	if m.Ha != nil && m.Ha.Link.Name != "" {
		r[m.Ha.Link.Name] = "HA link"
	}
	return r
}

// Interfaces is GET /v1/interfaces: every interface but the loopback, the configured ones first in the document's order.
func (s *Service) Interfaces(ctx context.Context) ([]InterfaceView, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := s.statusRunner().Run(ctx, apply.Cmd{Argv: []string{"ip", "-j", "addr", "show"}})
	if !r.OK() {
		return nil, &StatusReadError{"ip addr show failed: " + strings.TrimSpace(r.Stderr)}
	}
	var links []ipAddr
	if err := json.Unmarshal([]byte(r.Stdout), &links); err != nil {
		return nil, &StatusReadError{"ip addr show gave an unreadable answer"}
	}
	roles := map[string]string{}
	order := map[string]int{}
	if m, err := s.currentModel(); err == nil {
		roles = interfaceRoles(m)
		names := []string{m.Wan.Name}
		if m.Ha != nil && m.Ha.Shared != nil {
			names = append(names, m.Ha.Shared.Underlay)
		}
		for _, l := range m.Lans {
			names = append(names, l.Name)
		}
		if m.Ha != nil {
			names = append(names, m.Ha.Link.Name)
		}
		for i, n := range names {
			if _, ok := order[n]; !ok {
				order[n] = i + 1
			}
		}
	}
	out := []InterfaceView{}
	for _, l := range links {
		if l.LinkType == "loopback" || l.Ifname == "lo" {
			continue
		}
		v := InterfaceView{Name: l.Ifname, MAC: l.Address, State: strings.ToLower(l.Operstate), MTU: l.MTU, Addresses: []string{}, Role: roles[l.Ifname]}
		for _, a := range l.AddrInfo {
			v.Addresses = append(v.Addresses, a.Local+"/"+strconv.Itoa(a.Prefixlen))
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		oi, oj := order[out[i].Name], order[out[j].Name]
		if oi == 0 {
			oi = 1 << 30
		}
		if oj == 0 {
			oj = 1 << 30
		}
		return oi < oj
	})
	return out, nil
}

// StatusReadError is a status command that failed: the reply is 502, the box did not answer as expected.
type StatusReadError struct{ Msg string }

func (e *StatusReadError) Error() string { return e.Msg }

func interfaceRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any)) {
	mux.HandleFunc("GET "+InterfacesPath, func(w http.ResponseWriter, r *http.Request) { // R-API-29: scope read
		l, err := s.Interfaces(r.Context())
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, map[string]any{"interfaces": l})
	})
}
