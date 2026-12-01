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
	case len(n.Redistribute) > 0:
		return birdRedistFilter(n.Redistribute)
	}
	return []string{"    reject;"}
}

// birdBGPConf renders the BGP protocols of the routing section ("" lines when there is no BGP).
func birdBGPConf(m *model.Model) []string {
	b := m.Routing.BGP
	if b == nil {
		return nil
	}
	out := []string{"", fmt.Sprintf("# BGP, local AS %d (R-RTG-5). Each neighbor is the protocol dmzbgp_<name>.", b.ASN)}
	for _, n := range b.Neighbors {
		id := birdIdent(n.Name)
		in := "import all;"
		if n.Import != "" {
			in = "import filter " + birdFilterSym(n.Import) + ";"
		}
		var proto []string
		proto = append(proto, "protocol bgp dmzbgp_"+id+" {", fmt.Sprintf("    description \"dmz bgp %s\";", n.Name),
			fmt.Sprintf("    local %sas %d;", birdBGPSource(m, n), b.ASN), fmt.Sprintf("    neighbor %s as %d;", n.Address, n.ASN))
		if n.Multihop > 0 {
			proto = append(proto, fmt.Sprintf("    multihop %d;", n.Multihop))
		}
		if !n.DefaultOrigin {
			// direct: the channel is on the master table; the export filter is inline (the HA prelude, then the policy)
			proto = append(proto, "    ipv4 {", "        "+in, "        export filter {")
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
		proto = append(proto, "    ipv4 {", "        table "+tab+";", "        "+in)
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
