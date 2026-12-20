// SPDX-License-Identifier: GPL-2.0-only

// Package features says which features of the gateway a document uses and which it does not (R-AI-7). It is advice for the
// skill and the MCP server: it changes no rendered output and holds no secret, address or path, only ids, states and fixed text.
package features

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Weight orders the suggestions: high first, then medium. Core features are listed and never suggested (R-AI-7).
type Weight string

const (
	High   Weight = "high"
	Medium Weight = "medium"
	Core   Weight = "core"
)

// State is how a document stands towards a feature.
type State string

const (
	Configured    State = "configured"
	NotConfigured State = "not_configured"
	Declined      State = "declined" // switched off on purpose: never suggested (R-TIME-10)
)

type feature struct {
	ID, Title string
	Weight    Weight
	Keys      []string // the top-level model fields (json names) the feature reads
	// Used says the document uses the feature; Declined says it switched it off on purpose (nil: no such switch).
	Used     func(*model.Model) bool
	Declined func(*model.Model) bool
	Suggest  string
}

// Item is one row of the result.
type Item struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Weight     Weight `json:"weight"`
	State      State  `json:"state"`
	Suggestion string `json:"suggestion,omitempty"`
}

// Report is the result: every feature in table order, and the suggestions (high first) as ids.
type Report struct {
	Features    []Item   `json:"features"`
	Suggestions []string `json:"suggestions"`
}

func anyLan(m *model.Model, f func(*model.Lan) bool) bool {
	for _, l := range m.Lans {
		if f(l) {
			return true
		}
	}
	return false
}

// table is the one list (R-AI-7). Order within a weight is the order of the suggestions.
var table = []feature{
	{ID: "time", Title: "Time service (chrony, NTP for the LAN)", Weight: High, Keys: []string{"time"},
		Used: func(m *model.Model) bool { return m.Time != nil },
		Declined: func(m *model.Model) bool {
			return m.Time != nil && len(m.Lans) > 0 && !anyLan(m, func(l *model.Lan) bool { return !l.NtpOff })
		},
		Suggest: "Use schema_version 2: the gateway then keeps its own clock right and serves NTP to the LAN (DHCP option 42), with no further keys."},
	{ID: "shaping", Title: "Traffic shaping (CAKE) on the WAN", Weight: High, Keys: []string{"wan"},
		Used:    func(m *model.Model) bool { return m.Wan != nil && m.Wan.Shaping != nil },
		Suggest: "Add wan.shaping with the line's real down and up rates: CAKE keeps latency low when the link is busy (schema 2)."},
	{ID: "dhcp", Title: "DHCP service and reservations", Weight: High, Keys: []string{"lans"},
		Used: func(m *model.Model) bool {
			return anyLan(m, func(l *model.Lan) bool { return l.Dhcp.Enabled && len(l.Dhcp.Reservations) > 0 })
		},
		Suggest: "Give the servers and printers on the LAN a DHCP reservation, so their addresses stay fixed and they get a DNS name."},
	{ID: "dns", Title: "DNS service (resolver, lease names, query log)", Weight: High, Keys: []string{"dnsconf"},
		Used: func(m *model.Model) bool {
			return anyLan(m, func(l *model.Lan) bool { return l.Dns.Enabled && (l.Dns.RegisterLeases || l.Dns.QueryLog) }) || m.DnsConf.Dnssec
		},
		Suggest: "Turn on DNS for the LAN with lease names (register_leases) or DNSSEC, so clients resolve each other and validated answers come from the gateway."},
	{ID: "monitoring", Title: "Monitoring and the doctor", Weight: High, Keys: []string{"monitor_detail", "doctor", "api"},
		Used:    func(m *model.Model) bool { return m.MonitorDetail || m.Doctor != nil || m.API != nil },
		Suggest: "Enable monitor detail and the doctor settings, so `dmzctl doctor` and the alerts tell you about drift without being asked; `api.listen` opens the metrics to Prometheus."},
	{ID: "ha", Title: "High availability (a second node)", Weight: High, Keys: []string{"ha"},
		Used:    func(m *model.Model) bool { return m.Ha != nil },
		Suggest: "A second node with a shared VIP takes over when the first fails; the config is the same document with an ha: block."},
	{ID: "performance", Title: "Performance tuning (flowtable, counters, conntrack)", Weight: Medium, Keys: []string{"performance"},
		Used: func(m *model.Model) bool {
			p := m.Performance
			return p.Flowtable || p.RuleCounters || p.TunnelCounters || p.ConntrackMax != nil || p.Queues != nil
		},
		Suggest: "performance.flowtable offloads established flows; conntrack_max sizes the table for your client count."},
	{ID: "ipv6", Title: "IPv6", Weight: Medium, Keys: []string{"pd"},
		Used:    func(m *model.Model) bool { return m.IPv6On() },
		Suggest: "IPv6 on the WAN and the LAN (a tunnel or prefix delegation) is not set up."},
	{ID: "ddns", Title: "Dynamic DNS (a name kept at the WAN address)", Weight: Medium, Keys: []string{"ddns"},
		Used:    func(m *model.Model) bool { return m.DDNSOn() },
		Suggest: "On a DHCP WAN, a ddns: entry keeps a DNS name (Route53 or Cloudflare) pointed at the WAN address, so VPN clients and remote admins find the box (schema 2)."},
	{ID: "multiwan", Title: "Multi-WAN (a second internet line, failover)", Weight: Medium, Keys: []string{"uplinks"},
		Used:    func(m *model.Model) bool { return len(m.Uplinks) > 0 },
		Suggest: "With a second internet line, add it under uplinks in node.yml: new connections move to it within seconds when the WAN fails (R-MWAN-1)."},
	{ID: "interfaces", Title: "Plain interfaces (addresses on a NIC with no role)", Weight: Medium, Keys: []string{"interfaces"},
		Used:    func(m *model.Model) bool { return len(m.Interfaces) > 0 },
		Suggest: "A storage or management network the box only reaches out to gets its addresses from dmzctl ifconfig set; the firewall admits nothing from it (R-NET-17)."},
	{ID: "vpn", Title: "VPN sites and tunnels", Weight: Medium, Keys: []string{"namespaces"},
		Used:    func(m *model.Model) bool { return len(m.Namespaces) > 0 },
		Suggest: "Site-to-site WireGuard tunnels with a policy per tunnel are available under vpn:."},
	{ID: "routing", Title: "Internal routing (static routes, OSPF, BIRD)", Weight: Medium, Keys: []string{"routes", "routing", "bird"},
		Used:    func(m *model.Model) bool { return len(m.Routes) > 0 || m.Routing != nil || m.Bird != nil },
		Suggest: "Static routes, OSPF or BGP (BIRD) reach networks behind other routers without hand-written config."},
	{ID: "admin", Title: "Admin overlay (management over WireGuard)", Weight: Medium, Keys: []string{"admin"},
		Used:    func(m *model.Model) bool { return m.Admin != nil },
		Suggest: "The admin overlay keeps management traffic off the LAN and WAN (schema 2, an HA pair)."},
	{ID: "vip", Title: "Virtual IPs", Weight: Core, Keys: []string{"ha"},
		Used: func(m *model.Model) bool {
			return m.Ha != nil && (m.Ha.VipWan != nil || m.Ha.VipLan.Addr.IsValid())
		}},
	{ID: "dnat", Title: "Port forwards (DNAT)", Weight: Core, Keys: []string{"firewall"},
		Used: func(m *model.Model) bool { return len(m.Firewall.PortForwards) > 0 }},
	{ID: "snat", Title: "Source NAT pins (SNAT)", Weight: Core, Keys: []string{"firewall"},
		Used: func(m *model.Model) bool { return len(m.Firewall.Snat) > 0 }},
}

// Excluded lists the model's top-level fields no feature reads, with the reason (a test checks every field is in Keys or here).
var Excluded = map[string]string{
	"hostname":        "identity, not a feature",
	"prompt":          "how the login prompt shows the hostname (R-CFG-65), not a feature",
	"links":           "NIC plumbing every gateway has",
	"v2":              "the schema marker; the features it enables are listed on their own",
	"ddns_off":        "the switch of ddns (Q-DNS-13), read by the ddns feature through DDNSOn",
	"nflog_group":     "logging internals",
	"nflog_rate":      "logging internals",
	"sysctl":          "kernel tuning the doctor already reports",
	"sysctl_warnings": "findings, not a feature",
	"sysctl_alerts":   "findings, not a feature",
	"sysctl_auto":     "derived keys",
	"lldp":            "optional neighbour discovery default (R-LINK-14); off unless asked, so not a suggested feature",
	"logging":         "optional log shipping and storage settings (R-LOG-13); not suggested as a feature until Vector shipping is wired",
}

// Analyse is the report for a model (R-AI-7): the suggestions are the high and medium features not configured, high first.
func Analyse(m *model.Model) *Report {
	r := &Report{Features: []Item{}, Suggestions: []string{}}
	for _, f := range table {
		it := Item{ID: f.ID, Title: f.Title, Weight: f.Weight, State: NotConfigured}
		switch {
		case f.Declined != nil && f.Declined(m):
			it.State = Declined
		case f.Used(m):
			it.State = Configured
		case f.Weight != Core && f.Suggest != "":
			it.Suggestion = f.Suggest
		}
		r.Features = append(r.Features, it)
	}
	for _, w := range []Weight{High, Medium} {
		for _, it := range r.Features {
			if it.Weight == w && it.State == NotConfigured && it.Suggestion != "" {
				r.Suggestions = append(r.Suggestions, it.ID)
			}
		}
	}
	return r
}
