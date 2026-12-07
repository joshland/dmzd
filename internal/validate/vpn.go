// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"strings"
)

var (
	tunnelKeys = []string{"name", "listen_port", "address", "endpoint", "dns", "client_isolation", "isolate", "transit", "policy", "peers"}
	// R-CFG-26: peer keys
	peerKeys    = []string{"name", "ip", "public_key", "endpoint", "remote_prefixes", "policy", "routing", "bgp_asn", "bgp_source", "bgp_max_prefixes"}
	policyKeys  = []string{"default", "rules", "inbound", "egress_ip", "internet_allow_private"}
	inboundKeys = []string{"default", "rules"}
	ruleKeys    = []string{"action", "to", "proto", "ports"}
	inRuleKeys  = []string{"action", "from", "proto", "ports"}
)

type vtunnel struct {
	ns       string
	isolated bool
}

type pendingPolicy struct {
	path        string
	pol         any
	tunnel      string
	tunnelLevel bool
}

// parseNetFam reads a network of either family, strict (the endpoint networks, R-VPN-32).
func parseNetFam(v any) result[netip.Prefix] {
	if nonstr(v) {
		return result[netip.Prefix]{err: mustBeString}
	}
	p, e := parseNetAny(pystrip(pystr(v)), true)
	if e != "" {
		return result[netip.Prefix]{err: e}
	}
	return result[netip.Prefix]{v: p}
}

func unspecNet(n netip.Prefix) string {
	if n.Addr().Is6() {
		return "::/0"
	}
	return "0.0.0.0/0"
}

func (r *run) checkVPN(raw any) {
	if raw == nil {
		return
	}
	vpn, ok := raw.(dict)
	if !ok {
		r.err("vpn", "must be a mapping of namespace name -> definition")
		return
	}
	nsNames := map[string]bool{}
	tunnels := map[string]*vtunnel{}
	normTunnels := map[string]string{} // R-VAL-456: normalised name -> tunnel name
	peerNames := map[string]string{}   // by repr of the name -> tunnel
	peerKeysSeen := map[string]string{}
	ports := map[string]string{}
	var pending []pendingPolicy

	takeNS := func(name any, path string) bool {
		s := pystr(name)
		if !matchStr(reNS, name) || isReserved(s) {
			// R-CFG-25: a vpn namespace name
			r.err(path, "invalid namespace name '"+s+"' (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)")
			return false
		}
		k := pyrepr(name)
		if nsNames[k] {
			r.err(path, "namespace name '"+s+"' is already in use")
			return false
		}
		nsNames[k] = true
		return true
	}
	transit := func(path string, v any) *netip.Prefix {
		n, ok := chk(r, path, parseNet4(v))
		if !ok {
			return nil
		}
		if n.Bits() != 30 {
			r.err(path, "must be a /30 (host .1, namespace .2)")
			return nil
		}
		return &n
	}

	for _, nsname := range vpn.Keys() {
		nsV, _ := vpn.Get(nsname)
		npath := "vpn." + pystr(nsname)
		takeNS(nsname, npath)
		ns, ok := nsV.(dict)
		if !ok {
			r.err(npath, "must be a mapping")
			continue
		}
		r.unknown(npath, ns, []string{"transit", "tunnels"})
		var tl []any
		if tv := get(ns, "tunnels"); truthy(tv) {
			if l, ok := tv.([]any); ok {
				tl = l
			} else {
				r.err(npath+".tunnels", "must be a list")
			}
		}
		allIsolated := len(tl) > 0
		for _, t := range tl {
			if td, ok := t.(dict); !ok || get(td, "isolate") != true {
				allIsolated = false
			}
		}
		var nsTransit *netip.Prefix
		if get(ns, "transit") != nil {
			nsTransit = transit(npath+".transit", get(ns, "transit"))
			if nsTransit != nil {
				r.claims = append(r.claims, claim{npath + ".transit", *nsTransit})
			}
		} else if !allIsolated {
			r.err(npath+".transit", "required (a /30 between the host and the namespace)")
		}

		for ti, tv := range tl {
			tp := fmt.Sprintf("%s.tunnels[%d]", npath, ti)
			t, ok := tv.(dict)
			if !ok {
				r.err(tp, "must be a mapping")
				continue
			}
			r.unknown(tp, t, tunnelKeys)
			tnameV := get(t, "name")
			if !truthy(tnameV) || !matchStr(reIfname, tnameV) || isReserved(pystr(tnameV)) {
				r.err(tp+".name", "required, valid interface name, not a reserved word")
				continue
			}
			tname := pystr(tnameV)
			tp = fmt.Sprintf("%s.tunnels[%s]", npath, tname)
			if tunnels[tname] != nil || nsNames[pyrepr(tname)] {
				r.err(tp+".name", "'"+tname+"' is already used by another tunnel or namespace")
				continue
			}
			// R-VAL-456 (Q-VAL-9): the ruleset names a tunnel's sets with every '-' made '_'; two names that meet there would give nft one set twice
			norm := strings.ReplaceAll(tname, "-", "_")
			if other, dup := normTunnels[norm]; dup {
				r.err(tp+".name", "'"+tname+"' and '"+other+"' both become the firewall set name src_"+norm+"; rename one")
			} else {
				normTunnels[norm] = tname
			}

			iso := truthy(r.boolKey(tp, t, "isolate", false))
			r.boolKey(tp, t, "client_isolation", true)
			effTransit := nsTransit
			if iso {
				derived := pystr(nsname) + "-" + tname
				takeNS(derived, fmt.Sprintf("%s.isolate (namespace '%s')", tp, derived))
				if tt := get(t, "transit"); tt == nil {
					r.err(tp+".transit", "required when isolate is true (its own /30)")
				} else {
					effTransit = transit(tp+".transit", tt)
					if effTransit != nil {
						r.claims = append(r.claims, claim{tp + ".transit", *effTransit})
					}
				}
			} else if get(t, "transit") != nil {
				r.err(tp+".transit", "only used when isolate is true")
			}

			lp := get(t, "listen_port")
			if !intIn(lp, 1, 65535) {
				r.err(tp+".listen_port", "required, integer 1-65535")
			} else {
				n, _ := asBig(lp)
				if prev, dup := ports[n.String()]; dup {
					r.err(tp+".listen_port", fmt.Sprintf("%s already used by tunnel %s", n, prev))
				} else {
					ports[n.String()] = tname
				}
			}

			var addr *iface
			if get(t, "address") == nil {
				r.err(tp+".address", "required (CIDR, this end of the tunnel)")
			} else {
				addr = chkIface(r, tp+".address", parseIface4(get(t, "address")))
				if addr != nil {
					if addr.net.Bits() > 30 {
						r.err(tp+".address", "prefix must be /30 or larger")
					}
					if addr.isNetOrBroadcast() {
						r.err(tp+".address", "is the network/broadcast address")
					}
					r.claims = append(r.claims, claim{"vpn tunnel " + tname, addr.net})
				}
			}
			if get(t, "endpoint") != nil {
				chk(r, tp+".endpoint", parseEndpoint(get(t, "endpoint")))
			}
			for i, d := range r.each(tp+".dns", get(t, "dns")) {
				chk(r, fmt.Sprintf("%s.dns[%d]", tp, i), parseIP4(d))
			}

			tunnels[tname] = &vtunnel{ns: pystr(nsname), isolated: iso}
			if get(t, "policy") != nil {
				pending = append(pending, pendingPolicy{tp + ".policy", get(t, "policy"), tname, true})
			}

			var peers []any
			if pv := get(t, "peers"); truthy(pv) {
				l, ok := pv.([]any)
				if !ok {
					r.err(tp+".peers", "must be a list")
					continue
				}
				peers = l
			}
			ips := map[netip.Addr]any{}
			for pi, pv := range peers {
				pp := fmt.Sprintf("%s.peers[%d]", tp, pi)
				pr, ok := pv.(dict)
				if !ok {
					r.err(pp, "must be a mapping")
					continue
				}
				r.unknown(pp, pr, peerKeys)
				pn := get(pr, "name")
				if !truthy(pn) || !matchStr(reHostname, pn) {
					r.err(pp+".name", "required, lowercase letters/digits/hyphens")
				} else {
					pp = fmt.Sprintf("%s.peers[%s]", tp, pystr(pn))
					if prev, dup := peerNames[pyrepr(pn)]; dup {
						r.err(pp+".name", "already used in tunnel "+prev)
					}
					peerNames[pyrepr(pn)] = tname
				}
				if get(pr, "public_key") == nil {
					r.err(pp+".public_key", "required")
				} else if k, ok := chk(r, pp+".public_key", parseWGKey(get(pr, "public_key"))); ok {
					if prev, dup := peerKeysSeen[k]; dup {
						r.err(pp+".public_key", "same key as peer "+prev)
					}
					if truthy(pn) {
						peerKeysSeen[k] = pystr(pn)
					} else {
						peerKeysSeen[k] = pp
					}
				}
				if get(pr, "endpoint") != nil {
					chk(r, pp+".endpoint", parseEndpoint(get(pr, "endpoint")))
				}

				rp := get(pr, "remote_prefixes")
				routing := getd(pr, "routing", "static")
				if !isStr(routing, "static", "bird") {
					r.err(pp+".routing", "must be 'static' or 'bird'")
				}
				site := rp != nil
				if site {
					l, ok := rp.([]any)
					if !ok || len(l) == 0 {
						r.err(pp+".remote_prefixes", "must be a non-empty list of CIDRs")
					} else {
						for i, v := range l {
							rpath := fmt.Sprintf("%s.remote_prefixes[%d]", pp, i)
							if n, ok := chk(r, rpath, parseNetFam(v)); ok {
								if n.Bits() == 0 {
									r.err(rpath, unspecNet(n)+" is not allowed (internet access is a policy rule)")
								} else if n.Addr().Is6() && isStr(routing, "bird") {
									r.err(rpath, "IPv6 prefix "+n.String()+" is not supported with routing 'bird' (BGP over IPv6 is not built; use routing: static, R-VPN-32)")
								} else {
									r.claims = append(r.claims, claim{"vpn peer " + pystr(pn) + " prefix", n})
								}
							}
						}
					}
				}

				if get(pr, "ip") != nil {
					if ip, ok := chk(r, pp+".ip", parseIP4(get(pr, "ip"))); ok && addr != nil {
						switch {
						case !inNet(addr.net, ip):
							r.err(pp+".ip", fmt.Sprintf("%s is outside the tunnel subnet %s", ip, addr.net))
						case ip == addr.ip:
							r.err(pp+".ip", "same as the gateway end of the tunnel")
						case ip == addr.net.Addr() || ip == lastAddr(addr.net):
							r.err(pp+".ip", "is the network/broadcast address")
						}
						if prev, dup := ips[ip]; dup {
							r.err(pp+".ip", fmt.Sprintf("%s already used by peer %s", ip, pystr(prev)))
						}
						ips[ip] = pn
					}
				} else if !site || isStr(routing, "bird") {
					if site {
						r.err(pp+".ip", "required for BGP/bird peers")
					} else {
						r.err(pp+".ip", "required for clients")
					}
				}

				if isStr(routing, "bird") {
					if !site {
						r.err(pp+".routing", "'bird' needs remote_prefixes (used as the import filter)")
					} else {
						r.vpnBird = true
					}
					if !intIn(get(pr, "bgp_asn"), 1, 4294967295) {
						r.err(pp+".bgp_asn", "required, integer 1-4294967295")
					}
					if mv, has := pr.Get("bgp_max_prefixes"); has {
						if n, isInt := mv.(int64); !isInt || n < 1 || n > 1000000 {
							r.err(pp+".bgp_max_prefixes", "must be an integer from 1 to 1000000")
						}
					}
					if get(pr, "bgp_source") != nil {
						if src, ok := chk(r, pp+".bgp_source", parseIP4(get(pr, "bgp_source"))); ok && effTransit != nil {
							h1 := effTransit.Addr().Next()
							h2 := h1.Next()
							switch {
							case !inNet(*effTransit, src):
								r.err(pp+".bgp_source", fmt.Sprintf("%s is outside the transit subnet %s", src, *effTransit))
							case src == h2:
								r.err(pp+".bgp_source", fmt.Sprintf("%s is the namespace end; use the host end %s", src, h1))
							case src != h1:
								r.err(pp+".bgp_source", src.String()+" is the network/broadcast address")
							}
						}
					}
				} else {
					for _, k := range []string{"bgp_asn", "bgp_source", "bgp_max_prefixes"} {
						if has(pr, k) {
							r.err(pp+"."+k, "only valid with routing: bird")
						}
					}
				}

				if get(pr, "policy") != nil {
					pending = append(pending, pendingPolicy{pp + ".policy", get(pr, "policy"), tname, false})
				}
			}
		}
	}

	// pass 2: policies
	isolated := map[string]bool{}
	for n, t := range tunnels {
		if t.isolated {
			isolated[n] = true
		}
	}
	tunnelInet := map[string]bool{}
	type need struct {
		path, tunnel string
		level        bool
	}
	var needs []need
	for _, pp := range pending {
		inet := r.checkPolicy(pp.path, pp.pol, pp.tunnel, tunnels, isolated)
		if inet {
			tunnelInet[pp.tunnel] = true
		}
		pd, _ := pp.pol.(dict)
		if pd == nil {
			pd = emptyDict
		}
		if get(pd, "egress_ip") == nil {
			continue
		}
		eg, ok := chk(r, pp.path+".egress_ip", parseIP4(get(pd, "egress_ip")))
		if !ok {
			continue
		}
		allowed, kind := r.wanIPs, "a configured WAN address"
		if r.haOn && len(r.sharedWanIPs) > 0 {
			allowed, kind = r.sharedWanIPs, "a shared (ha.vip) WAN address"
		}
		if !allowed[eg] {
			r.err(pp.path+".egress_ip", fmt.Sprintf("%s is not %s%s", eg, kind, haveList(allowed)))
		}
		if !inet && !(pp.tunnelLevel && tunnelInet[pp.tunnel]) {
			needs = append(needs, need{pp.path, pp.tunnel, pp.tunnelLevel})
		}
	}
	for _, n := range needs {
		if !(n.level && tunnelInet[n.tunnel]) {
			r.err(n.path+".egress_ip", "set but there is no 'permit to: internet' rule to use it")
		}
	}
}

// haveList is the ` (have: ...)` suffix of R-VAL-320, R-VAL-321 (only when the set is not empty).
func haveList(m map[netip.Addr]bool) string {
	if len(m) == 0 {
		return ""
	}
	return " (have: " + addrSetList(m) + ")"
}

// R-CFG-27: policy keys
func (r *run) checkPolicy(path string, polV any, owner string, tunnels map[string]*vtunnel, isolated map[string]bool) bool {
	pol, ok := polV.(dict)
	if !ok {
		r.err(path, "must be a mapping")
		return false
	}
	r.unknown(path, pol, policyKeys)
	if !isStr(getd(pol, "default", "deny"), "allow", "deny") {
		r.err(path+".default", "must be 'allow' or 'deny'")
	}
	r.boolKey(path, pol, "internet_allow_private", false)

	rules := func(rpath string, lst any, keys []string, field string) bool {
		hasInet := false
		if lst == nil {
			return false
		}
		list, ok := lst.([]any)
		if !ok {
			r.err(rpath, "must be a list")
			return false
		}
		for i, rv := range list {
			rp := fmt.Sprintf("%s[%d]", rpath, i)
			rd, ok := rv.(dict)
			if !ok {
				r.err(rp, "must be a mapping")
				continue
			}
			r.unknown(rp, rd, keys)
			if !isStr(get(rd, "action"), "permit", "deny") {
				r.err(rp+".action", "must be 'permit' or 'deny'")
			}
			proto := get(rd, "proto")
			if proto != nil && !isStr(proto, "tcp", "udp", "icmp") {
				r.err(rp+".proto", "must be tcp, udp or icmp")
			}
			if has(rd, "ports") {
				if !isStr(proto, "tcp", "udp") {
					r.err(rp+".ports", "needs proto tcp or udp")
				}
				if e := parsePorts(get(rd, "ports")); e != "" {
					r.err(rp+".ports", e)
				}
			}
			tv := get(rd, field)
			if tv == nil {
				r.err(rp+"."+field, "required")
				continue
			}
			t := pystr(tv)
			switch {
			case t == "internet":
				if field == "from" {
					r.err(rp+".from", "'internet' is not valid for inbound rules")
				} else if isStr(get(rd, "action"), "permit") {
					hasInet = true
				}
			case t == "lan":
			case tunnels[t] != nil:
				if t == owner {
					r.err(rp+"."+field, "'"+t+"' is this tunnel; use client_isolation to control peer-to-peer")
				} else if isolated[owner] || isolated[t] {
					r.err(rp+"."+field, "'"+t+"' cannot be used: isolated tunnels never exchange traffic with other tunnels")
				}
			default:
				nets, nerr := ParseNetRange(t, false)
				if nerr != "" {
					msg := "unknown '" + t + "' (CIDR, 'lan'"
					if field == "to" {
						msg += ", 'internet', a tunnel name"
					}
					r.err(rp+"."+field, msg+")")
					continue
				}
				for _, n := range nets {
					if n.Bits() == 0 {
						r.err(rp+"."+field, unspecNet(n)+" is ambiguous; use 'internet'")
						break
					}
				}
			}
		}
		return hasInet
	}

	inet := rules(path+".rules", get(pol, "rules"), ruleKeys, "to")
	if inb := get(pol, "inbound"); inb != nil {
		id, ok := inb.(dict)
		if !ok {
			r.err(path+".inbound", "must be a mapping")
		} else {
			r.unknown(path+".inbound", id, inboundKeys)
			if !isStr(getd(id, "default", "deny"), "allow", "deny") {
				r.err(path+".inbound.default", "must be 'allow' or 'deny'")
			}
			rules(path+".inbound.rules", get(id, "rules"), inRuleKeys, "from")
		}
	}
	return inet
}

var _ = strings.Join
