// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/addrwatch"
	"net/http"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// Observe wires the exporter and the alert engine to the service: the configured interfaces and the units the plan starts are what gets watched.
func (s *Service) Observe(run apply.Runner, root, node string) {
	s.Alerts = &alerts.Engine{Node: node}
	s.run = run
	s.Metrics = &metrics.Source{Run: run, Root: root, Version: s.Version,
		Pending: s.Mgr.Status,
		Blocked: s.Mgr.Blocked,
		OSPF: func() int {
			m, err := s.currentModel()
			if err != nil || m.Routing == nil || m.Routing.OSPF == nil {
				return 0
			}
			n := 0
			for _, a := range m.Routing.OSPF.Areas {
				n += len(a.Interfaces)
			}
			return n
		},
		Chrony: func() bool {
			m, err := s.currentModel()
			return err == nil && m.Time != nil
		},
		LLDP: func() []string { // R-LINK-16: the links networkd receives LLDP on
			m, err := s.currentModel()
			if err != nil {
				return nil
			}
			return m.LLDPLinks()
		},
		SitePeers: func() []string { // R-IPSEC-18
			m, err := s.currentModel()
			if err != nil {
				return nil
			}
			var out []string
			for _, t := range m.Tunnels() {
				for _, p := range t.Peers {
					if p.Site() && len(p.PublicKey) >= 8 {
						out = append(out, p.PublicKey[:8])
					}
				}
			}
			return out
		},
		IPsec: func() []metrics.IPsecTunnel { // R-IPSEC-17
			m, err := s.currentModel()
			if err != nil {
				return nil
			}
			var out []metrics.IPsecTunnel
			for _, t := range m.IPsecTunnels() {
				out = append(out, metrics.IPsecTunnel{Name: t.Name, Namespace: t.Namespace})
			}
			return out
		},
		BGP: func() bool {
			m, err := s.currentModel()
			return err == nil && m.Routing != nil && m.Routing.BGP != nil
		},
		Links: func() []string {
			m, err := s.currentModel()
			if err != nil {
				return nil
			}
			names := []string{m.Wan.Name}
			for _, l := range m.Lans {
				names = append(names, l.Name)
			}
			if m.Ha != nil {
				names = append(names, m.Ha.Link.Name)
			}
			if m.Admin != nil {
				for _, p := range m.Admin.Paths {
					names = append(names, p.Iface)
				}
			}
			return names
		},
		Units: func() []string {
			m, err := s.currentModel()
			if err != nil {
				return nil
			}
			var u []string
			for _, sv := range render.Render(m).Services {
				if sv.State != nil && *sv.State == "started" {
					u = append(u, sv.Name)
				}
			}
			return u
		}}
}

func (s *Service) currentModel() (*model.Model, error) {
	b, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	v, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	return model.Resolve(v)
}

// Collect reads the metrics once and evaluates the alerts on them; the snapshot carries the alerts as dmz_alert_firing samples.
func (s *Service) Collect(ctx context.Context) *metrics.Snapshot {
	if s.Metrics == nil {
		return &metrics.Snapshot{Time: time.Now(), Samples: []metrics.Sample{{Name: "dmz_up", Value: 1}}}
	}
	sn := s.Metrics.Collect(ctx)
	sn.Samples = append(sn.Samples, s.bootSamples()...)
	sn.Samples = append(sn.Samples, s.uplink.Samples()...)
	sn.Samples = append(sn.Samples, s.multiWANSamples()...)
	if s.Alerts != nil {
		if m, err := s.currentModel(); err == nil {
			rules := append(alerts.Standard(m.Wan.Name), s.keyRule(), s.syncRule(), s.guardRule(), s.nicRule(), s.lldpWanRule(), alerts.LLDPNoNeighbour(), s.bootRule(), s.wanLeaseRule(), s.wanGatewayRule(), s.uplinkRule(), s.multiWANRule(), s.dupRule(), s.ddnsRule(), s.natHealRule())
			if v := m.DhcpVips(); len(v) > 0 { // R-DHCP-15: an HA node with DHCP counts what is sent to its LAN VIPs
				rules = append(rules, alerts.DHCPToVIP(alerts.DHCPVIPAddresses(v)))
			}
			s.Alerts.SetRules(rules)
		}
		s.Alerts.Eval(sn)
		sn.Samples = append(sn.Samples, s.Alerts.Samples()...)
	}
	return sn
}

// Watch evaluates the alerts every interval until ctx ends, so they move on without anyone scraping.
func (s *Service) Watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Collect(ctx)
		}
	}
}

func observeRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte) {
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(s.Collect(r.Context()).Text()))
	})
	mux.HandleFunc("GET /v1/alerts", func(w http.ResponseWriter, r *http.Request) {
		if s.Alerts == nil {
			reply(w, 200, map[string]any{"alerts": []any{}})
			return
		}
		reply(w, 200, map[string]any{"alerts": s.Alerts.List(r.URL.Query().Get("all") != "")})
	})
	mux.HandleFunc("POST /v1/alerts/ack", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID, Subject string }
		if err := jsonUnmarshal(body(r), &req); err != nil || s.Alerts == nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "give {\"ID\":..., \"Subject\":...}"})
			return
		}
		if err := s.Alerts.Ack(req.ID, req.Subject); err != nil {
			reply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		reply(w, 200, map[string]any{"acknowledged": true})
	})
}

// wanLeaseRule is AL-WAN-2 (R-ALERT-10, Q-ALERT-4): the WAN is DHCP and the node that should hold it has no IPv4 lease.
func (s *Service) wanLeaseRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		f, ok := addrwatch.Lease(ctx, s.run, s.Root, m)
		if !ok {
			return nil
		}
		return alerts.WANLeaseConds(f)
	}
}

// wanGatewayRule is AL-WAN-3 (R-ALERT-13): an HA node whose WAN gateway does not answer. The ping runs in the background every 5 s.
func (s *Service) wanGatewayRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		if m.Wan.Monitor != nil { // wan.monitor replaces the gateway-only alert with AL-WAN-4 (R-ALERT-14)
			return nil
		}
		if s.wanGw.Every == 0 {
			s.wanGw.Every = 5 * time.Second
		}
		g, ok := s.wanGw.Get(s.run, m)
		if !ok {
			return nil
		}
		return alerts.WANGatewayConds(g)
	}
}

// uplinkRule is AL-WAN-4 (R-ALERT-14): `wan.monitor` is on and no target answers. The pings run in the background every interval.
func (s *Service) uplinkRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		if peer, ok := cur.Get("dmz_ha_wan_holder", "holder", "peer"); ok && peer == 1 { // the peer holds the shared WAN: this node has none to ping (R-ALERT-12)
			return nil
		}
		ts, ok := s.uplink.Get(s.run, s.Root, m)
		if !ok {
			return nil
		}
		return alerts.UplinkConds(m.Wan.Name, m.Wan.Monitor.DownAfter, ts)
	}
}

// natHealRule is the daemon's part of R-NAT-9: at the first look after it starts and whenever the nat_leak counter rose (R-NAT-8: the guard dropped a LAN
// source after NAT, so an entry without NAT exists), it deletes the conntrack entries that leave the WAN without NAT, at most once per natleak.MinInterval.
// The heal logs its own journal line (tag dmz-nat). It raises nothing itself: AL-NAT-1 is the standard rule on the same counter.
func (s *Service) natHealRule() alerts.Rule {
	return func(cur, _ *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		scope, ok := natleak.ScopeOf(m)
		if !ok {
			return nil
		}
		n, have := cur.Get("dmz_nft_counter_packets_total", "name", natleak.Counter)
		s.natMu.Lock()
		due := s.natWatch.Due(time.Now(), n, have)
		s.natMu.Unlock()
		if !due {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = natleak.Heal(ctx, runnerExec(s.run), scope, "dmzd: nat_leak counter")
		return nil
	}
}

// runnerExec is natleak.Exec over an apply.Runner: stdout, or an error carrying stderr.
func runnerExec(run apply.Runner) natleak.Exec {
	return func(ctx context.Context, argv ...string) (string, error) {
		r := run.Run(ctx, apply.Cmd{Argv: argv})
		if r.Err != nil {
			return r.Stdout, r.Err
		}
		if r.Code != 0 {
			return r.Stdout, fmt.Errorf("%s: exit status %d: %s", argv[0], r.Code, strings.TrimSpace(r.Stderr))
		}
		return r.Stdout, nil
	}
}

// dupRule is AL-NET-9 (R-ALERT-11, Q-ALERT-4): another MAC answers for one of this node's addresses. The probes run in the background every 15 s.
func (s *Service) dupRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		if s.dups.Every == 0 {
			s.dups.Every = 15 * time.Second
		}
		return alerts.DuplicateConds(s.dups.Get(s.run, m))
	}
}

// nicRule is AL-NET-8 (R-NET-13): on every collection, the physical NICs that the configuration does not name and that hold a global address. It looks at the
// live links, so the alert holds while a NIC stays outside dmzd's control and clears when it is named or loses its addresses; it needs no apply to move.
func (s *Service) nicRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r := s.run.Run(ctx, apply.Cmd{Argv: []string{"ip", "-j", "-d", "addr", "show"}})
		if !r.OK() {
			return nil
		}
		_, _, outside, err := apply.ClassifyNICs(r.Stdout, apply.ExtrasFromModel(m), nil)
		if err != nil {
			return nil
		}
		return alerts.NICOutsideConds(outside)
	}
}

// lldpWanRule is AL-LINK-1 (R-LINK-14): the WAN sends LLDP. It reads the configuration, so it holds while the setting does and clears when it is removed.
func (s *Service) lldpWanRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		return alerts.LLDPWanConds(m.Wan.Name, m.WanLLDPAdvertise())
	}
}

// ddnsRule is AL-DDNS-1 (R-DNS-30, Q-DNS-13): a dynamic DNS name whose last update failed. On each collection it also starts the update when the WAN address
// changed, so the admin never has to start the unit.
func (s *Service) ddnsRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		if s.run == nil {
			return nil
		}
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.ddnsKick.Check(ctx, s.run, s.Root, m)
		fs, ok := addrwatch.DDNSFailures(s.Root, m)
		if !ok {
			return nil
		}
		return alerts.DDNSConds(fs)
	}
}
