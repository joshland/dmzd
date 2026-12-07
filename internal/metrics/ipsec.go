// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
)

// IPsecTunnel is a configured IPsec tunnel as the exporter needs it (R-IPSEC-17).
type IPsecTunnel struct{ Name, Namespace string }

// ipsecState keeps the child SA id last seen per tunnel: a new id is a rekey (the first sight counts none).
type ipsecState struct {
	mu   sync.Mutex
	last map[string]string
	n    map[string]float64
}

func (i *ipsecState) rekeys(name, id string) float64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.last == nil {
		i.last, i.n = map[string]string{}, map[string]float64{}
	}
	if old, seen := i.last[name]; seen && id != old && id != "" {
		i.n[name]++
	}
	if id != "" {
		i.last[name] = id
	}
	return i.n[name]
}

// ipsec exports the IPsec tunnels of the configuration beside the WireGuard ones (R-IPSEC-17): the family dmz_vpn_tunnel_* with kind "ipsec" and the connection
// name as the peer label. A tunnel charon does not list, or a charon that does not answer, is down and has no counters. The SAs are read over VICI.
func (s *Source) ipsec(now time.Time, add func(string, float64, ...string)) {
	if s.IPsec == nil {
		return
	}
	tunnels := s.IPsec()
	if len(tunnels) == 0 {
		return
	}
	var sas []vici.SA
	var err error
	if s.SAs != nil {
		sas, err = s.SAs()
	} else {
		sas, err = vici.ListSAs(s.path(vici.Socket), 3*time.Second)
	}
	for _, t := range tunnels {
		l := []string{"tunnel", t.Name, "kind", "ipsec", "peer", t.Name}
		if t.Namespace != "" {
			l = append(l, "namespace", t.Namespace)
		}
		up := append(append([]string{}, l...), "site", "true") // R-IPSEC-18: an IPsec tunnel is always a site
		state, _, ch := vici.State(sas, t.Name)
		if err != nil || state != vici.Up || ch == nil {
			add("dmz_vpn_tunnel_up", 0, up...)
			continue
		}
		add("dmz_vpn_tunnel_up", 1, up...)
		add("dmz_vpn_tunnel_rekeys_total", s.ipsecs.rekeys(t.Name, ch.UniqueID), l...)
		add("dmz_vpn_tunnel_sa_age_seconds", float64(ch.InstallSeconds), l...)
		for _, d := range []struct {
			dir      string
			bytes, p int64
		}{{"in", ch.BytesIn, ch.PacketsIn}, {"out", ch.BytesOut, ch.PacketsOut}} {
			add("dmz_vpn_tunnel_bytes_total", float64(d.bytes), append(append([]string{}, l...), "direction", d.dir)...)
			add("dmz_vpn_tunnel_packets_total", float64(d.p), append(append([]string{}, l...), "direction", d.dir)...)
		}
	}
	_ = now
}
