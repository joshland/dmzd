// SPDX-License-Identifier: GPL-2.0-only

// Package metrics collects the state a firewall operator watches (links, conntrack, services, named nft counters, HA state, WireGuard handshakes, a pending apply)
// and writes it in the Prometheus text format (docs/admin/OBSERVABILITY.md). It has no client library: the format is a few lines of text. Reading
// goes through apply.Runner and a root prefix, so tests need no host.
package metrics

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
)

// Label is one label of a sample.
type Label struct{ K, V string }

// Sample is one value of a metric.
type Sample struct {
	Name   string
	Labels []Label
	Value  float64
}

// Snapshot is what one collection saw.
type Snapshot struct {
	Time    time.Time
	Samples []Sample
}

// Get returns the value of the first sample with the name and the given label values (k, v pairs), and whether there was one.
func (s *Snapshot) Get(name string, kv ...string) (float64, bool) {
	for _, x := range s.Samples {
		if x.Name != name {
			continue
		}
		ok := true
		for i := 0; i+1 < len(kv); i += 2 {
			found := false
			for _, l := range x.Labels {
				if l.K == kv[i] && l.V == kv[i+1] {
					found = true
				}
			}
			ok = ok && found
		}
		if ok {
			return x.Value, true
		}
	}
	return 0, false
}

// Source is where the numbers come from.
type Source struct {
	Run       apply.Runner
	Root      string // prefix of /sys, /proc and /run (tests)
	Version   string
	Links     func() []string       // interface names worth reporting (the configured ones)
	Units     func() []string       // systemd units that should be active
	Pending   func() *apply.Pending // the apply that waits for its confirm
	BGP       func() bool           // the configuration has internal BGP: ask BIRD for the sessions (R-RTG-5)
	OSPF      func() int            // the number of interfaces the configuration runs OSPF on, 0 for none (R-RTG-1)
	Chrony    func() bool           // the configuration has a time section: ask chronyd (R-TIME-13)
	LLDP      func() []string       // the interfaces networkd receives LLDP on, none for off: ask networkctl for the neighbours (R-LINK-16)
	Blocked   func() string         // why applies are refused after a corrupt apply state, "" when they are not (R-APPLY-55)
	Now       func() time.Time
	SitePeers func() []string           // the first 8 characters of the public key of each WireGuard site peer (R-IPSEC-18: only a site is expected to be up)
	IPsec     func() []IPsecTunnel      // the configured IPsec tunnels (R-IPSEC-17); nil or empty: none
	SAs       func() ([]vici.SA, error) // the SAs charon holds; nil: read them over VICI at vici.Find(Root)

	store  storageCache // the directory sizes, refreshed every storageEvery (R-API-16)
	wg     wgState      // rekey counts and tunnel round trips (R-IPSEC-17)
	ipsecs ipsecState   // the child SA last seen per IPsec tunnel (R-IPSEC-17)
}

func (s *Source) path(p string) string { return filepath.Join(s.Root, p) }

// withDmzd is the units plus dmzd.service itself, once.
func withDmzd(units []string) []string {
	for _, u := range units {
		if u == "dmzd.service" {
			return units
		}
	}
	return append(append([]string{}, units...), "dmzd.service")
}

func (s *Source) readInt(p string) (float64, bool) {
	b, err := os.ReadFile(s.path(p))
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	return v, err == nil
}

// Collect reads everything once. A source that cannot be read leaves its samples out; the other metrics are not affected.
func (s *Source) Collect(ctx context.Context) *Snapshot {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	sn := &Snapshot{Time: now()}
	add := func(name string, v float64, kv ...string) {
		var ls []Label
		for i := 0; i+1 < len(kv); i += 2 {
			ls = append(ls, Label{kv[i], kv[i+1]})
		}
		sn.Samples = append(sn.Samples, Sample{name, ls, v})
	}
	add("dmz_up", 1)
	add("dmz_build_info", 1, "version", s.Version)

	if s.Links != nil {
		for _, ifc := range s.Links() {
			base := "/sys/class/net/" + ifc
			if _, err := os.Stat(s.path(base)); err != nil {
				add("dmz_link_present", 0, "iface", ifc)
				continue
			}
			add("dmz_link_present", 1, "iface", ifc)
			if v, ok := s.readInt(base + "/carrier"); ok {
				add("dmz_link_carrier", v, "iface", ifc)
			}
			for _, st := range []string{"rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"} {
				if v, ok := s.readInt(base + "/statistics/" + st); ok {
					add("dmz_link_"+st+"_total", v, "iface", ifc)
				}
			}
		}
	}
	s.haGuard(sn.Time, add)
	if v, ok := s.readInt("/proc/sys/net/netfilter/nf_conntrack_count"); ok {
		add("dmz_conntrack_entries", v)
	}
	if v, ok := s.readInt("/proc/sys/net/netfilter/nf_conntrack_max"); ok {
		add("dmz_conntrack_max", v)
	}
	if b, err := os.ReadFile(s.path("/run/dmz/ha.state")); err == nil {
		st := strings.TrimSpace(string(b))
		for _, name := range []string{"MASTER", "BACKUP", "FAULT"} {
			v := 0.0
			if st == name {
				v = 1
			}
			add("dmz_ha_state", v, "state", name)
		}
	}
	if b, err := os.ReadFile(s.path(paths.HAHeldFile)); err == nil { // R-HA-59: the persistent hold; no file = no hold, so no sample
		v := 0.0
		if t := strings.TrimSpace(string(b)); t != "" && t != "0" {
			v = 1
		}
		add("dmz_ha_held", v)
	}
	if s.Units != nil && s.Run != nil {
		units := s.Units()
		if len(units) > 0 {
			r := s.Run.Run(ctx, apply.Cmd{Argv: append([]string{"systemctl", "is-active"}, units...)})
			lines := strings.Split(strings.TrimSpace(r.Stdout), "\n")
			for i, u := range units {
				v := 0.0
				if i < len(lines) && strings.TrimSpace(lines[i]) == "active" {
					v = 1
				}
				add("dmz_service_active", v, "unit", u)
			}
		}
		s.unitResources(ctx, withDmzd(units), add) // R-API-16
	}
	s.storage(sn.Time, add)
	if s.Run != nil {
		s.nftCounters(ctx, add)
		s.nftRuleCounters(ctx, add)
		s.wireguard(ctx, sn.Time, add)
		s.ipsec(sn.Time, add) // R-IPSEC-17
		if s.BGP != nil && s.BGP() {
			s.bgp(ctx, add)
		}
		if s.OSPF != nil {
			if n := s.OSPF(); n > 0 {
				s.ospf(ctx, n, add)
			}
		}
		if s.Chrony != nil && s.Chrony() {
			s.chrony(ctx, add)
		}
		if s.LLDP != nil {
			if links := s.LLDP(); len(links) > 0 {
				s.lldp(ctx, links, add)
			}
		}
	}
	if s.Pending != nil {
		if p := s.Pending(); p != nil {
			add("dmz_apply_pending", 1)
			add("dmz_apply_pending_seconds_left", p.Deadline.Sub(sn.Time).Seconds())
		} else {
			add("dmz_apply_pending", 0)
		}
	}
	if l, err := (&expiry.Store{Path: s.path(paths.ExpiryFile)}).List(); err == nil { // R-CLI-38: runtime switches that revert by themselves; negative = overdue
		for _, e := range l {
			add("dmz_expiry_seconds_left", e.Deadline.Sub(sn.Time).Seconds(), "switch", e.Kind, "name", e.Target)
		}
		add("dmz_expiry_pending", float64(len(l)))
	}
	s.apiCert(sn.Time, add)
	if s.Blocked != nil {
		v := 0.0
		if s.Blocked() != "" {
			v = 1
		}
		add("dmz_apply_state_corrupt", v)
	}
	return sn
}

// APICertFile is the API certificate the metrics describe (dmzd serve's default --cert).
const APICertFile = "/etc/dmz/api.crt"

// apiCert exports the state of this node's API certificate on a node with the pair CA (R-API-20, AL-API-1): whether the pair CA issued it and the
// seconds until it expires. A node without the CA (standalone, R-API-3) exports nothing.
func (s *Source) apiCert(now time.Time, add func(string, float64, ...string)) {
	ca := pairca.LoadCert(s.Root)
	if ca == nil {
		return
	}
	in, err := pairca.Describe(s.path(APICertFile), ca)
	if err != nil {
		add("dmz_api_cert_pair_ca", 0)
		return
	}
	v := 0.0
	if in.ByCA {
		v = 1
	}
	add("dmz_api_cert_pair_ca", v)
	add("dmz_api_cert_seconds_left", in.NotAfter.Sub(now).Seconds())
	add("dmz_pair_ca_seconds_left", ca.NotAfter.Sub(now).Seconds())
}

// nftRuleCounters exports the traffic accounting of the VPN policy rules (R-VPN-15, the rules' own counters): what each site-to-site or road-warrior
// policy rule has passed, by tunnel chain and rule comment (the comment names the rule, e.g. "s2s-rig2: permit lan"). From the same listing it exports the
// senders of DHCP to a LAN VIP (R-DHCP-15): one dmz_dhcp_to_vip_sender{kind,sender} per address in the sender sets.
func (s *Source) nftRuleCounters(ctx context.Context, add func(string, float64, ...string)) {
	r := s.Run.Run(ctx, apply.Cmd{Argv: []string{"nft", "-j", "list", "ruleset"}})
	if !r.OK() {
		return
	}
	for _, x := range ParseDHCPVIPSenders(r.Stdout) {
		add("dmz_dhcp_to_vip_sender", 1, "kind", x.Kind, "sender", x.Sender)
	}
	for _, c := range parseRuleCounters(r.Stdout) {
		labels := []string{"table", c.table, "chain", c.chain, "rule", c.rule}
		add("dmz_vpn_rule_packets_total", c.packets, labels...)
		add("dmz_vpn_rule_bytes_total", c.bytes, labels...)
	}
}

func (s *Source) nftCounters(ctx context.Context, add func(string, float64, ...string)) {
	r := s.Run.Run(ctx, apply.Cmd{Argv: []string{"nft", "-j", "list", "counters"}})
	if !r.OK() {
		return
	}
	for _, c := range parseCounters(r.Stdout) {
		add("dmz_nft_counter_packets_total", c.packets, "table", c.table, "name", c.name)
		add("dmz_nft_counter_bytes_total", c.bytes, "table", c.table, "name", c.name)
	}
}

// wgRecent is how long after a handshake a WireGuard peer counts as connected (the protocol rejects a session after 180 s, as `dmzctl status` does).
const wgRecent = 180

// wireguard exports the WireGuard peers of the main namespace and of every VPN namespace (R-IPSEC-17: the tunnels live in namespaces, so
// `wg show all dump` of the main namespace saw none of them). The legacy dmz_wg_peer_* series keep their names and gain a `namespace` label for a peer
// inside one; dmz_vpn_tunnel_* is the family shared with IPsec (`kind` is "wireguard" or "ipsec"): up (a handshake within wgRecent), the bytes in and out, and the
// age of the session. The peer label is the first 8 characters of the public key.
func (s *Source) wireguard(ctx context.Context, now time.Time, add func(string, float64, ...string)) {
	spaces := []string{""}
	if r := s.Run.Run(ctx, apply.Cmd{Argv: []string{"ip", "netns", "list"}}); r.OK() {
		for _, ln := range strings.Split(r.Stdout, "\n") {
			if f := strings.Fields(ln); len(f) > 0 {
				spaces = append(spaces, f[0])
			}
		}
	}
	var probes []wgProbe
	for _, ns := range spaces {
		s.wgInterfaceStats(ctx, ns, add)
		argv := []string{"wg", "show", "all", "dump"}
		if ns != "" {
			argv = append([]string{"ip", "netns", "exec", ns}, argv...)
		}
		r := s.Run.Run(ctx, apply.Cmd{Argv: argv})
		if !r.OK() {
			continue
		}
		for _, p := range parseWgDump(r.Stdout) {
			l := []string{"iface", p.iface, "peer", p.peer}
			t := []string{"tunnel", p.iface, "kind", "wireguard", "peer", p.peer}
			if ns != "" {
				l = append(l, "namespace", ns)
				t = append(t, "namespace", ns)
			}
			add("dmz_wg_peer_latest_handshake_seconds", p.handshake, l...)
			add("dmz_wg_peer_receive_bytes_total", p.rx, l...)
			add("dmz_wg_peer_transmit_bytes_total", p.tx, l...)
			up, age := 0.0, 0.0
			if p.handshake > 0 {
				age = now.Sub(time.Unix(int64(p.handshake), 0)).Seconds()
				if age <= wgRecent {
					up = 1
				}
			}
			upl := t
			if s.isSitePeer(p.peer) { // R-IPSEC-18: marked, so the alert is raised for a site and not for a road warrior that is away
				upl = append(append([]string{}, t...), "site", "true")
			}
			add("dmz_vpn_tunnel_up", up, upl...)
			add("dmz_vpn_tunnel_rekeys_total", s.wg.rekeys(ns, p.iface, p.peer, p.handshake), t...)
			if rtt, ok := s.wg.rtt(ns, p.iface, p.peer); ok {
				add("dmz_vpn_tunnel_rtt_seconds", rtt, t...)
			}
			if up == 1 {
				if a := hostAddr(p.allowed); a != "" {
					probes = append(probes, wgProbe{ns: ns, iface: p.iface, peer: p.peer, addr: a})
				}
			}
			add("dmz_vpn_tunnel_bytes_total", p.rx, append(append([]string{}, t...), "direction", "in")...)
			add("dmz_vpn_tunnel_bytes_total", p.tx, append(append([]string{}, t...), "direction", "out")...)
			if p.handshake > 0 {
				add("dmz_vpn_tunnel_sa_age_seconds", age, t...)
			}
		}
	}
	s.wg.refresh(s.Run, probes)
}

func (s *Source) isSitePeer(peer string) bool {
	if s.SitePeers == nil {
		return false
	}
	for _, k := range s.SitePeers() {
		if k == peer {
			return true
		}
	}
	return false
}

// Text writes the snapshot in the Prometheus text exposition format, grouped by metric name.
func (s *Snapshot) Text() string {
	byName := map[string][]Sample{}
	var names []string
	for _, x := range s.Samples {
		if _, ok := byName[x.Name]; !ok {
			names = append(names, x.Name)
		}
		byName[x.Name] = append(byName[x.Name], x)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		typ := "gauge"
		if strings.HasSuffix(n, "_total") {
			typ = "counter"
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", n, help[n], n, typ)
		for _, x := range byName[n] {
			b.WriteString(n)
			if len(x.Labels) > 0 {
				b.WriteByte('{')
				for i, l := range x.Labels {
					if i > 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, `%s="%s"`, l.K, escape(l.V))
				}
				b.WriteByte('}')
			}
			b.WriteString(" " + strconv.FormatFloat(x.Value, 'g', -1, 64) + "\n")
		}
	}
	return b.String()
}

func escape(v string) string {
	return strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n").Replace(v)
}

var help = map[string]string{
	"dmz_up":                                  "dmzd is running",
	"dmz_build_info":                          "the dmzd version, as a label",
	"dmz_link_present":                        "the configured interface exists",
	"dmz_link_carrier":                        "the interface has carrier",
	"dmz_link_rx_bytes_total":                 "bytes received on the interface",
	"dmz_link_tx_bytes_total":                 "bytes sent on the interface",
	"dmz_link_rx_errors_total":                "receive errors on the interface",
	"dmz_link_tx_errors_total":                "transmit errors on the interface",
	"dmz_link_rx_dropped_total":               "received packets dropped by the interface",
	"dmz_link_tx_dropped_total":               "transmit packets dropped by the interface",
	"dmz_conntrack_entries":                   "connection tracking entries in use",
	"dmz_conntrack_max":                       "connection tracking table size",
	"dmz_ha_state":                            "this node's VRRP state (1 for the current one)",
	"dmz_ha_held":                             "1 while `dmzctl ha hold on` keeps every shared address of this node offline (R-HA-59)",
	"dmz_service_active":                      "a managed systemd unit is active",
	"dmz_unit_cpu_user_seconds_total":         "CPU time the unit's processes spent in user mode (its cgroup)",
	"dmz_unit_cpu_system_seconds_total":       "CPU time the unit's processes spent in the kernel (its cgroup)",
	"dmz_unit_memory_bytes":                   "memory the unit's cgroup uses now (memory.current, page cache included)",
	"dmz_unit_memory_peak_bytes":              "the most memory the unit's cgroup has used since it started (memory.peak)",
	"dmz_unit_swap_bytes":                     "swap the unit's cgroup uses",
	"dmz_unit_oom_kills_total":                "processes of the unit the kernel killed for lack of memory",
	"dmz_unit_tasks":                          "processes and threads in the unit's cgroup",
	"dmz_unit_io_read_bytes_total":            "bytes the unit read from block devices",
	"dmz_unit_io_write_bytes_total":           "bytes the unit wrote to block devices",
	"dmz_unit_pressure_waiting_seconds_total": "time some of the unit's tasks waited for the resource (cgroup PSI some)",
	"dmz_unit_restarts_total":                 "times systemd restarted the unit since it was loaded (NRestarts)",
	"dmz_dir_bytes":                           "bytes in the regular files of a directory that grows on a firewall (refreshed every 5 minutes)",
	"dmz_dir_files":                           "regular files in that directory",
	"dmz_nft_counter_packets_total":           "packets counted by a named nftables counter",
	"dmz_nft_counter_bytes_total":             "bytes counted by a named nftables counter",
	"dmz_lldp_up":                             "networkctl answered the LLDP query (only on a box with LLDP enabled on a link, R-LINK-16)",
	"dmz_lldp_link_enabled":                   "a link networkd receives LLDP on (R-LINK-14)",
	"dmz_lldp_neighbor":                       "a neighbour heard by LLDP on a link: the switch or host at the other end, by chassis id, port and system name (R-LINK-16)",
	"dmz_dhcp_to_vip_sender":                  "a host that sent DHCP by unicast to a LAN VIP in the last hour (R-DHCP-15); kind relay (udp sport 67) or client (sport 68)",
	"dmz_vpn_rule_packets_total":              "packets passed by a VPN policy rule (its own counter), by chain and rule comment",
	"dmz_vpn_rule_bytes_total":                "bytes passed by a VPN policy rule (its own counter), by chain and rule comment",
	"dmz_wg_peer_latest_handshake_seconds":    "unix time of the peer's latest handshake, 0 if none",
	"dmz_wg_peer_receive_bytes_total":         "bytes received from the WireGuard peer",
	"dmz_wg_peer_transmit_bytes_total":        "bytes sent to the WireGuard peer",
	"dmz_vpn_tunnel_up":                       "1 when the tunnel's peer has a live session (WireGuard: a handshake within 180 s; IPsec: an IKE SA and a child SA installed), by tunnel, kind and peer",
	"dmz_vpn_tunnel_bytes_total":              "bytes through the tunnel's peer, by direction (in, out)",
	"dmz_vpn_tunnel_packets_total":            "packets through the tunnel's interface, by direction (in, out); per interface, not per peer",
	"dmz_vpn_tunnel_rekeys_total":             "sessions the exporter has seen renewed for the tunnel's peer since it started (WireGuard: a new handshake; IPsec: a new child SA)",
	"dmz_vpn_tunnel_rtt_seconds":              "round trip of an ICMP probe through the tunnel to the peer's single tunnel address, when it has one and answered",
	"dmz_vpn_tunnel_sa_age_seconds":           "age of the tunnel's current session (WireGuard: the latest handshake; IPsec: the child SA)",
	"dmz_apply_pending":                       "an apply waits for its confirm",
	"dmz_apply_pending_seconds_left":          "seconds until the pending apply rolls back",
	"dmz_apply_state_corrupt":                 "1 when the state of an earlier apply is unreadable and applies are refused",
	"dmz_alert_firing":                        "an alert is firing (1) or resolved (0)",
	"dmz_chrony_up":                           "chronyd answers chronyc",
	"dmz_chrony_synchronised":                 "the clock is synchronised to a real source (not unsynchronised, not the orphan fallback)",
	"dmz_chrony_stratum":                      "this node's NTP stratum",
	"dmz_chrony_offset_seconds":               "the absolute system clock offset from NTP time",
	"dmz_chrony_root_delay_seconds":           "the root delay to the reference",
	"dmz_chrony_sources":                      "NTP sources chrony knows",
	"dmz_chrony_sources_reachable":            "NTP sources that answered in the last 8 polls",
	"dmz_ospf_interfaces":                     "interfaces the configuration runs OSPF on",
	"dmz_ospf_birdc_ok":                       "BIRD answered the question about the OSPF neighbors",
	"dmz_ospf_neighbor_full":                  "the OSPF adjacency with the neighbor is Full",
	"dmz_ospf_neighbors":                      "OSPF neighbors seen",
	"dmz_ospf_neighbors_full":                 "OSPF neighbors in state Full",
	"dmz_ha_guard_up":                         "the HA guard's status file is fresh (the guard runs)",
	"dmz_ha_guard_status_age_seconds":         "seconds since the guard wrote its status file",
	"dmz_ha_guard_phase":                      "the guard's phase (1 for the current one)",
	"dmz_ha_guard_ready":                      "the guard says this node is ready to take over",
	"dmz_ha_guard_hold":                       "the guard holds this node in FAULT (the VRRP hold track file)",
	"dmz_ha_guard_takeback_blocked":           "the guard refuses a takeback (blocked)",
	"dmz_ha_guard_takebacks":                  "takebacks counted in the current window",
	"dmz_ha_guard_takeback_failed":            "failed takebacks (tb_failed)",
	"dmz_ha_guard_delay_seconds":              "the current takeback delay (backoff)",
	"dmz_ha_wan_present":                      "the shared WAN's address is present on this node",
	"dmz_ha_wan_holder":                       "who holds the shared WAN (label holder)",
	"dmz_ha_guard_path_up":                    "a link-local heartbeat path of the HA pair is up",
	"dmz_ha_guard_path_drops":                 "frames dropped on the heartbeat path",
	"dmz_ha_guard_path_last_seen_seconds":     "seconds since the peer was last seen on the path",
	"dmz_ha_path_flapping":                    "the path is flapping (R-HA-25)",
	"dmz_ha_path_damped":                      "1 while the path is up but damping holds it not-up for decisions (penalty above the reuse threshold, or hold-up); 0 when trusted or down",
	"dmz_ha_path_penalty":                     "the path's damping penalty",
	"dmz_ha_rolerate_changes":                 "role changes in the limiter's window (R-HA-30)",
	"dmz_ha_rolerate_tripped":                 "the role-change limiter has tripped",
	"dmz_ha_guard_alarm":                      "an alarm the guard raised (label id: AL-HA-25, -30, -31)",
	"dmz_ha_peer_clock_offset_seconds":        "the peer's clock minus this node's, smoothed (R-HA-34)",
	"dmz_ha_lease_seconds_left":               "seconds until the shared WAN lease expires",
	"dmz_api_cert_pair_ca":                    "1 when this node's API certificate is issued by the pair CA (only on a node with the pair CA, R-API-20)",
	"dmz_api_cert_seconds_left":               "seconds until this node's API certificate expires (only on a node with the pair CA; renewed 30 days before)",
	"dmz_pair_ca_seconds_left":                "seconds until the pair CA expires (R-API-18)",
	"dmz_expiry_pending":                      "runtime switches with a pending expiry (monitor on --for, dns override --for, R-CLI-38)",
	"dmz_expiry_seconds_left":                 "seconds until the switch is reverted (negative: overdue, the daemon has not reverted it)",
	"dmz_bgp_birdc_ok":                        "BIRD answered the question about the BGP sessions (0: birdc failed, no session metric follows)",
	"dmz_bgp_session_up":                      "the BGP session with the neighbor is Established",
	"dmz_bgp_neighbor_info":                   "the neighbor's address and AS, as labels (always 1)",
	"dmz_bgp_routes_imported":                 "routes imported from the neighbor (after the import filter)",
	"dmz_bgp_routes_exported":                 "routes exported to the neighbor",
	"dmz_bgp_routes_preferred":                "imported routes that are the best path",
	"dmz_uplink_up":                           "a multi-WAN member answers its check (R-MWAN-8; labels uplink and tier)",
	"dmz_uplink_active":                       "new connections leave by this multi-WAN member (R-MWAN-8)",
	"dmz_uplink_rtt_seconds":                  "the round trip of a multi-WAN member's last answered check (R-MWAN-8)",
	"dmz_uplink_switches_total":               "how often the multi-WAN selector changed the active set since dmzd started (R-MWAN-8)",
	"dmz_uplink_target_up":                    "an uplink target of wan.monitor answered its last ping (labels target and kind)",
	"dmz_uplink_target_rtt_seconds":           "the round trip of the last answered ping to an uplink target",
	"dmz_bgp_import_filtered_total":           "routes from the neighbor that the import filter refused",
}
