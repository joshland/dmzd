// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Internal BGP (R-RTG-5 to R-RTG-7, Q-RTG-1): one `protocol bgp dmzbgp_<name>` per neighbor in /etc/bird/dmz-routing.conf.
//
// import: the named filter, or `import all`. export: the named filter, or the sources of `redistribute`, or nothing (design B11).
// default_originate: BIRD has no switch for it, and a blackhole default in the master table would be exported by any filter that accepts
// static routes (OSPF, the kernel protocol). So the neighbor gets a table of its own that holds the default and nothing else of the master's
// but what its export says: dmzbgp_t_<name>, one pipe between it and the master table (it imports only what BGP learned, so the default never
// reaches the master table) and the BGP channel on that table.

// birdBGPSource is the `local` part of the neighbor's protocol: an address, a LAN zone's address, or none.
func birdBGPSource(m *model.Model, n model.BGPNeighbor) string {
	if n.Source == "" {
		return ""
	}
	for _, l := range m.Lans {
		if l.Zone == n.Source || l.Name == n.Source {
			return l.Addr.Addr.String() + " "
		}
	}
	for _, it := range m.Interfaces { // Q-NET-12: a plain or dummy interface, by its first IPv4 address
		if it.Name == n.Source {
			for _, a := range it.Addrs {
				if a.Addr.Is4() {
					return a.Addr.String() + " "
				}
			}
		}
	}
	return n.Source + " " // an IPv4 address, as written
}

// birdRedistFilter is the export of a neighbor that redistributes: the named sources are accepted and everything else is not.
func birdRedistFilter(sources []string) []string {
	var conds []string
	for _, s := range sources {
		switch s {
		case "connected":
			conds = append(conds, "RTS_DEVICE")
		case "static":
			conds = append(conds, "RTS_STATIC")
		}
	}
	return []string{"    if source ~ [ " + strings.Join(conds, ", ") + " ] then accept;", "    reject;"}
}

// birdAnnounceFilter is the export of a neighbor with `announce:` (R-RTG-16): the named sources, then the named networks, and nothing else. A network is announced from any
// source but BGP unless `learned` is declared: a route learned from a neighbor is passed on only by that declaration (R-RTG-14).
func birdAnnounceFilter(a model.BGPAnnounce) []string {
	var src []string
	if a.Connected {
		src = append(src, "RTS_DEVICE")
	}
	if a.Static {
		src = append(src, "RTS_STATIC")
	}
	if a.Learned {
		src = append(src, "RTS_BGP")
	}
	var out []string
	if len(src) > 0 {
		out = append(out, "    if source ~ [ "+strings.Join(src, ", ")+" ] then accept;")
	}
	if len(a.Nets) > 0 {
		var nets []string
		for _, p := range a.Nets {
			nets = append(nets, p.String())
		}
		cond := "net ~ [ " + birdPrefixSet(nets, true) + " ]"
		if !a.Learned {
			cond = "source != RTS_BGP && " + cond
		}
		out = append(out, "    if "+cond+" then accept;")
	}
	return append(out, "    reject;")
}

// birdRole is the file that holds the node's role for BIRD (R-RTG-8): `define DMZ_STANDBY = true|false;`. dmzd seeds the configured role when the file is missing (create-only, Q-RTG-5); the HA gate
// script rewrites it on every VRRP state change and runs `birdc configure` (a reload, never a session restart).
const birdRole = "/etc/bird/dmz-role.conf"

// birdBGPHAPrelude is what every BGP export does first under HA (R-RTG-8): prepend the local AS while this node is the standby, so the core prefers the
// MASTER's path, and announce the VIP as the next hop. Empty without HA.
func birdBGPHAPrelude(m *model.Model, n model.BGPNeighbor) []string {
	if m.Ha == nil || m.Routing == nil || m.Routing.BGP == nil {
		return nil
	}
	var out []string
	if n := m.Routing.BGP.StandbyPrepend; n > 0 {
		out = append(out, "    if DMZ_STANDBY then {")
		for i := int64(0); i < n; i++ {
			out = append(out, fmt.Sprintf("        bgp_path.prepend(%d);", m.Routing.BGP.ASN))
		}
		out = append(out, "    }")
	}
	if vip := routingVIPFor(m, n.Address); vip != "" { // R-HA-19: the VIP of the neighbor's own zone
		out = append(out, "    bgp_next_hop = "+vip+";")
	}
	return out
}

// birdBGPExport is the body of the export filter of a neighbor (never empty: nothing to export is `reject;`).
func birdBGPExport(m *model.Model, n model.BGPNeighbor) []string {
	switch {
	case n.Export != "":
		for _, f := range m.Routing.Filters {
			if f.Name == n.Export {
				var out []string
				if !birdExportDeclaresBGP(f) { // R-RTG-14: a route learned from a neighbor is not passed on unless the filter says so
					out = append(out, birdNoReexport)
				}
				for _, rule := range f.Rules {
					out = append(out, birdRule(rule, routingVIPFor(m, n.Address))...)
				}
				v := f.Default
				if v == "" {
					v = "reject"
				}
				return append(out, "    "+v+";")
			}
		}
	case len(n.Announce) > 0: // R-RTG-16: announce is the declared form of redistribute
		return birdAnnounceFilter(m.BGPPolicyOf(n).Announce)
	case len(n.Redistribute) > 0:
		return birdRedistFilter(n.Redistribute)
	}
	return []string{"    reject;"}
}

// birdBGPImport is the import part of the neighbor's channel (R-RTG-12, R-RTG-13): an inline filter that holds the guards, then the rules of the named
// filter or `accept`, and the limit of accepted prefixes. Indented for the channel.
func birdBGPImport(m *model.Model, n model.BGPNeighbor) []string {
	allowDefault := n.AllowDefault || birdImportDeclaresDefault(m, n.Import) // a rule of the named filter that accepts 0.0.0.0/0 is a declaration too
	body := birdImportGuards(m, "RTG", allowDefault)
	pol := m.BGPPolicyOf(n)
	if len(pol.Deny) > 0 { // R-RTG-15: deny beats allow; the other zones' remote networks are denied too
		var nets []string
		for _, d := range pol.Deny {
			nets = append(nets, d.Net.String())
		}
		body = append(body, "    if net ~ [ "+birdPrefixSet(nets, true)+" ] then reject;")
	}
	if pol.Restricted { // R-RTG-16: only what accept: (or the zone's bound) names is believed
		if len(pol.Accept) == 0 {
			body = append(body, "    reject;")
			out := []string{"        import filter {"}
			out = append(out, indentLines(body, "        ")...)
			return append(out, "        };", "        "+birdImportLimit(n.MaxPrefixes))
		}
		var nets []string
		for _, a := range pol.Accept {
			nets = append(nets, a.String())
		}
		cond := "! (net ~ [ " + birdPrefixSet(nets, true) + " ])"
		if allowDefault { // allow_default is its own declaration: the default route is not held to the set
			cond += " && net != 0.0.0.0/0"
		}
		body = append(body, "    if "+cond+" then reject;")
	}
	verdict := "accept"
	for _, f := range m.Routing.Filters {
		if f.Name != n.Import {
			continue
		}
		for _, rule := range f.Rules {
			body = append(body, birdRule(rule, routingVIPFor(m, n.Address))...)
		}
		if verdict = f.Default; verdict == "" {
			verdict = "reject"
		}
	}
	body = append(body, "    "+verdict+";")
	out := []string{"        import filter {"}
	out = append(out, indentLines(body, "        ")...)
	return append(out, "        };", "        "+birdImportLimit(n.MaxPrefixes))
}

// birdImportDeclaresDefault reports that the named import filter has an accepting rule whose match is 0.0.0.0/0 (alone, or with a range that reaches length 0).
func birdImportDeclaresDefault(m *model.Model, name string) bool {
	for _, f := range m.Routing.Filters {
		if f.Name != name {
			continue
		}
		for _, r := range f.Rules {
			if r.Action == "accept" && r.Match != nil && r.Match.Bits() == 0 && (r.Match.Addr().Is4()) && (r.GE == nil || *r.GE == 0 || r.OrLonger) {
				return true
			}
		}
	}
	return false
}

// birdBGPConf renders the BGP protocols of the routing section ("" lines when there is no BGP).
func birdBGPConf(m *model.Model) []string {
	b := m.Routing.BGP
	if b == nil {
		return nil
	}
	out := []string{"", fmt.Sprintf("# BGP, local AS %d (R-RTG-5). Each neighbor is the protocol dmzbgp_<name>.", b.ASN),
		"# Every import refuses martians and this box's own networks, and a default route unless the neighbor has allow_default (R-RTG-12); an export never passes",
		"# a BGP-learned route on unless its filter accepts `source: bgp` (R-RTG-14)."}
	out = append(out, birdGuardDefines(m, "RTG")...)
	for _, n := range b.Neighbors {
		id := birdIdent(n.Name)
		in := birdBGPImport(m, n)
		var proto []string
		proto = append(proto, "protocol bgp dmzbgp_"+id+" {", fmt.Sprintf("    description \"dmz bgp %s\";", n.Name),
			fmt.Sprintf("    local %sas %d;", birdBGPSource(m, n), b.ASN), fmt.Sprintf("    neighbor %s as %d;", n.Address, n.ASN))
		if n.Multihop > 0 {
			proto = append(proto, fmt.Sprintf("    multihop %d;", n.Multihop))
		}
		if !n.DefaultOrigin {
			// direct: the channel is on the master table; the export filter is inline (the HA prelude, then the policy)
			proto = append(proto, "    ipv4 {")
			proto = append(proto, in...)
			proto = append(proto, "        export filter {")
			proto = append(proto, indentLines(append(birdBGPHAPrelude(m, n), birdBGPExport(m, n)...), "        ")...)
			proto = append(proto, "        };")
			if n.NextHopSelf && m.Ha == nil { // under HA the next hop is the VIP (R-RTG-8)
				proto = append(proto, "        next hop self;")
			}
			proto = append(proto, "    };", "}")
			out = append(out, "")
			out = append(out, proto...)
			continue
		}
		// default_originate: a table of its own, the default route in it, and two pipes to the master table (R-RTG-7)
		tab := "dmzbgp_t_" + id
		proto = append(proto, "    ipv4 {", "        table "+tab+";")
		proto = append(proto, in...)
		if pre := birdBGPHAPrelude(m, n); len(pre) > 0 { // under HA: the role prepend and the VIP, then everything in the neighbor's table
			proto = append(proto, "        export filter {")
			proto = append(proto, indentLines(pre, "        ")...)
			proto = append(proto, "            accept;", "        };")
		} else {
			proto = append(proto, "        export all;")
		}
		if n.NextHopSelf && m.Ha == nil {
			proto = append(proto, "        next hop self;")
		}
		proto = append(proto, "    };", "}")
		out = append(out, "", "ipv4 table "+tab+";",
			"protocol static dmzbgp_def_"+id+" {", "    ipv4 { table "+tab+"; };", "    route 0.0.0.0/0 blackhole;", "}",
			// master -> the neighbor's table: what the export says (a pipe's export is master to peer); the neighbor's routes -> master
			"protocol pipe dmzbgp_pipe_"+id+" {", "    table master4;", "    peer table "+tab+";", "    import where source = RTS_BGP;", "    export filter {")
		out = append(out, indentLines(birdBGPExport(m, n), "    ")...)
		out = append(out, "    };", "}", "")
		out = append(out, proto...)
	}
	return out
}
