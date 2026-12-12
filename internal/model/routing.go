// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"
	"strconv"
)

// Routing is the internal routing section (schema v2; docs/dev/design/routing-nat-v2.md S3, Q-FEAT-5): OSPF on the LAN zones, the
// static protocol for the S1 routes, and named import and export filters. It is separate from Bird, the WAN and BGP section.
type Routing struct {
	RouterID     netip.Addr  `json:"router_id"`
	ExportRoutes bool        `json:"export_routes"`         // R-RTG-2: the S1 routes go to BIRD's static protocol
	OSPF         *OSPF       `json:"ospf,omitempty"`        // nil unless routing.ospf.enabled
	BGP          *BGP        `json:"bgp,omitempty"`         // nil unless routing.bgp.enabled (R-RTG-5)
	Filters      []Filter    `json:"filters"`               // in file order
	PrefixSets   []PrefixSet `json:"prefix_sets,omitempty"` // R-RTG-16: named prefix lists, in file order
}

// PrefixSet is one entry of routing.prefix_sets (R-RTG-16): a name for a list of IPv4 networks.
type PrefixSet struct {
	Name string         `json:"name"`
	Nets []netip.Prefix `json:"nets"`
}

// OSPF is the enabled OSPF protocol (R-RTG-2). Import and Export name a filter; "" accepts everything.
type OSPF struct {
	Version int64      `json:"version"` // 2 (IPv4) or 3 (IPv6)
	Areas   []OSPFArea `json:"areas"`
	Import  string     `json:"import"`
	Export  string     `json:"export"`
}

// BGP is the enabled BGP section (R-RTG-5): the local AS and the neighbors, in file order.
type BGP struct {
	ASN            int64         `json:"asn"`
	StandbyPrepend int64         `json:"standby_prepend"` // R-RTG-8: AS-path prepends while this node is the HA standby (default 2)
	Neighbors      []BGPNeighbor `json:"neighbors"`
}

// BGPNeighbor is one neighbor. Source is "" (BIRD picks), an IPv4 address or a zone name as written; Import and Export name a filter ("" imports
// everything; an empty Export with no Redistribute exports nothing, design B11); Redistribute lists connected and static.
type BGPNeighbor struct {
	Name          string     `json:"name"`
	Address       netip.Addr `json:"address"`
	ASN           int64      `json:"asn"`
	Source        string     `json:"source,omitempty"`
	Multihop      int64      `json:"multihop,omitempty"`
	Via           string     `json:"via,omitempty"`          // Q-RTG-2: the zone or wan the neighbor's session arrives on, when its address is on no attached network
	ConnectOnly   bool       `json:"connect_only,omitempty"` // Q-RTG-2: this node always opens the session; nothing is admitted inbound
	NextHopSelf   bool       `json:"next_hop_self,omitempty"`
	DefaultOrigin bool       `json:"default_originate,omitempty"`
	Import        string     `json:"import,omitempty"`
	Export        string     `json:"export,omitempty"`
	Redistribute  []string   `json:"redistribute,omitempty"`
	MaxPrefixes   int64      `json:"max_prefixes,omitempty"`  // R-RTG-13: accepted prefixes before the session restarts; 0 is the default (1000)
	AllowDefault  bool       `json:"allow_default,omitempty"` // R-RTG-12: the neighbor may announce 0.0.0.0/0 (declared)
	// Accept and Announce are `accept:` and `announce:` as written (R-RTG-16): prefixes, prefix_sets names or keywords (a scalar is a list of one).
	Accept   []string `json:"accept,omitempty"`
	Announce []string `json:"announce,omitempty"`
}

// OSPFArea is one area; ID is the id as written: "0" or a dotted id.
type OSPFArea struct {
	ID         string      `json:"id"`
	Interfaces []OSPFIface `json:"interfaces"`
}

// OSPFIface is one interface of an area. Cost, Hello and Dead are nil when not set (BIRD's defaults apply).
type OSPFIface struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // broadcast | ptp | nbma | ptmp | stub
	Cost     *int64 `json:"cost"`
	Hello    *int64 `json:"hello"`
	Dead     *int64 `json:"dead"`
	Passive  bool   `json:"passive"`
	AuthType string `json:"auth_type,omitempty"` // "" or md5
	KeyID    int64  `json:"key_id,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
}

// Filter is a named filter: rules in order, then the Default verdict (accept | reject).
type Filter struct {
	Name    string       `json:"name"`
	Default string       `json:"default"`
	Rules   []FilterRule `json:"rules"`
}

// FilterRule is one rule. Match is nil when the rule has no prefix; Source is "" or ospf | static | device; Preference and
// OSPFMetric are nil when not set; Action is accept or reject.
type FilterRule struct {
	Match      *netip.Prefix `json:"match"`
	OrLonger   bool          `json:"or_longer"`
	GE         *int64        `json:"ge,omitempty"` // R-RTG-6: a prefix length range of Match (BIRD net ~ [P{ge,le}]); nil when not set
	LE         *int64        `json:"le,omitempty"`
	Source     string        `json:"source"`
	Preference *int64        `json:"preference"`
	OSPFMetric *int64        `json:"ospf_metric"`
	LocalPref  *int64        `json:"local_pref,omitempty"` // R-RTG-6, BGP
	MED        *int64        `json:"med,omitempty"`
	NextHop    string        `json:"next_hop,omitempty"` // R-RTG-6: an IPv4 address or "vip"
	Action     string        `json:"action"`
}

// resolveRouting reads the `routing` section of a validated v2 document; nil when there is none.
func resolveRouting(cfg dict, lans []*Lan) *Routing {
	if !has(cfg, "routing") {
		return nil
	}
	r := sub(cfg, "routing")
	rt := &Routing{Filters: []Filter{}}
	if v := get(r, "router_id"); v != nil {
		rt.RouterID = ip4(v)
	} else {
		rt.RouterID = lans[0].Addr.Addr
	}
	rt.ExportRoutes = truthy(getd(sub(r, "static"), "export_routes", false))
	if o := sub(r, "ospf"); truthy(getd(o, "enabled", false)) {
		ospf := &OSPF{Version: i64(getd(o, "version", int64(2))), Import: str(getd(o, "import", "")), Export: str(getd(o, "export", ""))}
		for _, a := range items(o, "areas") {
			ad := a.(dict)
			area := OSPFArea{ID: areaID(get(ad, "id")), Interfaces: []OSPFIface{}}
			for _, x := range items(ad, "interfaces") {
				area.Interfaces = append(area.Interfaces, resolveOSPFIface(x.(dict)))
			}
			ospf.Areas = append(ospf.Areas, area)
		}
		rt.OSPF = ospf
	}
	if b := sub(r, "bgp"); truthy(getd(b, "enabled", false)) {
		bgp := &BGP{ASN: i64(get(b, "asn")), StandbyPrepend: i64(getd(b, "standby_prepend", int64(2)))}
		for _, x := range items(b, "neighbors") {
			nd := x.(dict)
			n := BGPNeighbor{Name: str(get(nd, "name")), Address: ip4(get(nd, "address")), ASN: i64(get(nd, "asn")), Source: str(getd(nd, "source", "")),
				NextHopSelf: truthy(getd(nd, "next_hop_self", false)), DefaultOrigin: truthy(getd(nd, "default_originate", false)),
				Import: str(getd(nd, "import", "")), Export: str(getd(nd, "export", "")), Via: str(getd(nd, "via", "")), ConnectOnly: truthy(getd(nd, "connect_only", false)),
				AllowDefault: truthy(getd(nd, "allow_default", false)), Accept: strOrList(get(nd, "accept")), Announce: strOrList(get(nd, "announce"))}
			if v := optI64(get(nd, "multihop")); v != nil {
				n.Multihop = *v
			}
			if v := optI64(get(nd, "max_prefixes")); v != nil {
				n.MaxPrefixes = *v
			}
			for _, rd := range items(nd, "redistribute") {
				n.Redistribute = append(n.Redistribute, str(rd))
			}
			bgp.Neighbors = append(bgp.Neighbors, n)
		}
		rt.BGP = bgp
	}
	if ps, ok := get(r, "prefix_sets").(dict); ok { // R-RTG-16
		for _, kk := range ps.Keys() {
			k := str(kk)
			set := PrefixSet{Name: k}
			for _, x := range items(ps, k) {
				set.Nets = append(set.Nets, must(netip.ParsePrefix(str(x))).Masked())
			}
			rt.PrefixSets = append(rt.PrefixSets, set)
		}
	}
	for _, f := range items(r, "filters") {
		rt.Filters = append(rt.Filters, resolveFilter(f.(dict)))
	}
	return rt
}

// areaID is the area id as text: an integer 0 is "0", a dotted id stays as written.
func areaID(v any) string {
	if n, ok := v.(int64); ok {
		return strconv.FormatInt(n, 10)
	}
	return str(v)
}

func resolveOSPFIface(d dict) OSPFIface {
	f := OSPFIface{Name: str(get(d, "name")), Type: str(getd(d, "type", "broadcast")), Cost: optI64(get(d, "cost")),
		Hello: optI64(get(d, "hello")), Dead: optI64(get(d, "dead")), Passive: truthy(getd(d, "passive", false))}
	if has(d, "auth") {
		au := sub(d, "auth")
		f.AuthType = str(get(au, "type"))
		f.KeyID = i64(get(au, "key_id"))
		f.KeyFile = str(get(au, "key_file"))
	}
	return f
}

func resolveFilter(d dict) Filter {
	f := Filter{Name: str(get(d, "name")), Default: str(getd(d, "default", "reject")), Rules: []FilterRule{}}
	for _, x := range items(d, "rules") {
		rd := x.(dict)
		rule := FilterRule{OrLonger: truthy(getd(rd, "or_longer", false)), Source: str(getd(rd, "source", "")), Action: str(get(rd, "action"))}
		rule.GE, rule.LE = optI64(get(rd, "ge")), optI64(get(rd, "le"))
		if has(rd, "match") {
			p := must(netip.ParsePrefix(str(get(rd, "match"))))
			rule.Match = &p
		}
		if has(rd, "set") {
			s := sub(rd, "set")
			rule.Preference = optI64(get(s, "preference"))
			rule.OSPFMetric = optI64(get(s, "ospf_metric"))
			rule.LocalPref = optI64(get(s, "local_pref"))
			rule.MED = optI64(get(s, "med"))
			rule.NextHop = str(getd(s, "next_hop", ""))
		}
		f.Rules = append(f.Rules, rule)
	}
	return f
}

// NeighborDev is the interface a BGP neighbor's session arrives on (Q-RTG-2): the zone or wan its `via` names, else the one whose network holds its address; "" when none
// does (the validator refuses such a neighbor unless it is connect_only). The firewall, the doctor and the self-test all ask this one question.
func (m *Model) NeighborDev(n BGPNeighbor) string {
	if n.Via == "wan" {
		return m.Wan.Name
	}
	if n.Via != "" {
		for _, l := range m.Lans {
			if l.Zone == n.Via || l.Name == n.Via {
				return l.Name
			}
		}
		return ""
	}
	for _, l := range m.Lans {
		for _, net := range l.Networks() {
			if net.Contains(n.Address) {
				return l.Name
			}
		}
	}
	if m.Wan.Addr != nil && m.Wan.Addr.Net.Contains(n.Address) {
		return m.Wan.Name
	}
	return ""
}

// strOrList reads a list of strings or a single string (accept: any).
func strOrList(v any) []string {
	if s, ok := v.(string); ok {
		return []string{s}
	}
	return strList(v)
}
