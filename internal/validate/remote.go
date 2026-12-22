// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"strings"
)

// MaxRemoteNetworks is the most lan.remote_networks entries in a document (R-VAL-443).
const MaxRemoteNetworks = 256

// remoteNetOK says what is wrong with a remote network, "" when nothing: a unicast IPv4 network of at least a /8 (a router never hides the whole address space behind a zone).
func remoteNetOK(p netip.Prefix) string {
	a := p.Addr()
	switch {
	case p.Bits() < 8 || p.Bits() > 32:
		return "the prefix length must be from 8 to 32"
	case a.IsUnspecified() || a.As4()[0] == 0:
		return "must not be in 0.0.0.0/8"
	case a.IsLoopback():
		return "must not be in 127.0.0.0/8"
	case a.IsLinkLocalUnicast():
		return "must not be in 169.254.0.0/16"
	case a.IsMulticast() || a.As4()[0] >= 240:
		return "must be a unicast network"
	}
	return ""
}

// checkRemoteNetworks validates every zone's lan.remote_networks (R-VAL-443, R-NAT-7, Q-FW-13): the networks behind a router on the zone, declared and never learned. Each is a canonical
// IPv4 network that overlaps neither a zone's own network, the WAN or the HA networks, a static route, a relay subnet, nor another remote network; the one exception is a
// network equal to a relay subnet of the same zone (Q-VAL-11).
// R-CFG-53: lan[].remote_networks (schema 2)
func checkRemoteNetworks(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	zones := relayZones(cfg)
	total := 0
	for _, z := range zones {
		allow, _ := remoteAllow(z.d)
		total += len(allow)
	}
	if total > MaxRemoteNetworks {
		err("lan.remote_networks", fmt.Sprintf("%d remote networks in all, at most %d (R-VAL-443)", total, MaxRemoteNetworks))
	}
	var claims []claim
	for _, z := range zones {
		rz := zoneOfDict(z.d)
		for _, n := range rz.nets {
			if n.Addr().Is4() {
				claims = append(claims, claim{"the LAN zone " + rz.name, n})
			}
		}
		if dh, ok := get(z.d, "dhcp").(dict); ok {
			for i, e := range listOf(get(dh, "relay_subnets")) {
				if d, ok := e.(dict); ok {
					if res := parseNet4(get(d, "subnet")); res.err == "" {
						claims = append(claims, claim{fmt.Sprintf("%s.dhcp.relay_subnets[%d]", z.path, i), res.v})
					}
				}
			}
		}
	}
	for _, c := range relayOtherNets(cfg) {
		claims = append(claims, claim{c.label + " network", c.net})
	}
	for i, e := range listOf(get(cfg, "routes")) {
		if d, ok := e.(dict); ok {
			if p, msg := parseNetAny(pystrip(pystr(get(d, "to"))), true); msg == "" && hasStr(get(d, "to")) && p.Addr().Is4() {
				claims = append(claims, claim{fmt.Sprintf("routes[%d]", i), p})
			}
		}
	}
	v2 := isV2(cfg)
	for _, z := range zones {
		if !has(z.d, "remote_networks") {
			continue
		}
		base := z.path + ".remote_networks"
		if !v2 {
			err(base, "needs schema_version: 2 (R-NAT-7)")
			continue
		}
		list, ok := remoteAllow(z.d)
		if rd, isMap := get(z.d, "remote_networks").(dict); isMap { // R-RTG-15: {allow, deny, learn}
			errs = append(errs, checkRemoteMap(cfg, base, rd)...)
			base += ".allow"
			if !ok || len(list) == 0 {
				err(base, "required: a non-empty list of IPv4 networks")
				continue
			}
		} else if !ok || len(list) == 0 {
			err(base, "must be a non-empty list of IPv4 networks, or a mapping with allow, deny and learn (R-RTG-15)")
			continue
		}
		for i, e := range list {
			p := fmt.Sprintf("%s[%d]", base, i)
			if _, isStr := e.(string); !isStr {
				err(p, "must be an IPv4 network such as 10.40.0.0/16")
				continue
			}
			res := parseNet4(e)
			if res.err != "" {
				err(p, res.err)
				continue
			}
			if msg := remoteNetOK(res.v); msg != "" {
				err(p, fmt.Sprintf("%s: %s", res.v, msg))
				continue
			}
			for _, c := range claims {
				// Q-VAL-11: the same network as a relay subnet of its own zone is accepted; both lists then say the same thing (R-NAT-7)
				if c.net == res.v && strings.HasPrefix(c.label, z.path+".dhcp.relay_subnets[") {
					continue
				}
				// Q-RTG-9: an envelope may hold the box's own networks, routes and relay subnets (they are carved out of it); it may not sit
				// inside one of them, equal one, or overlap another remote network
				if c.net.Overlaps(res.v) && !(c.net.Bits() > res.v.Bits() && !strings.Contains(c.label, ".remote_networks")) {
					err(p, fmt.Sprintf("%s overlaps %s (%s)", res.v, c.label, c.net))
				}
			}
			claims = append(claims, claim{p, res.v})
		}
	}
	return errs
}

// behindNets are the IPv4 networks behind a router on a LAN zone that a port forward's `to` and a SNAT `from` may name: the destinations of the static routes (R-RT-3), the remote networks
// (R-NAT-7) and the relay subnets (R-DHCP-11) of the raw document. Entries that do not validate are left out; their own checks say why.
func behindNets(cfg dict) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range routeNets(cfg) {
		if p.Addr().Is4() {
			out = append(out, p)
		}
	}
	for _, z := range relayZones(cfg) {
		allow, _ := remoteAllow(z.d)
		for _, e := range allow {
			if s, ok := e.(string); ok {
				if res := parseNet4(s); res.err == "" && remoteNetOK(res.v) == "" {
					out = append(out, res.v)
				}
			}
		}
		if dh, ok := get(z.d, "dhcp").(dict); ok {
			for _, e := range listOf(get(dh, "relay_subnets")) {
				if d, ok := e.(dict); ok {
					if res := parseNet4(get(d, "subnet")); res.err == "" {
						out = append(out, res.v)
					}
				}
			}
		}
	}
	return out
}

// remoteAllow is the list of a zone's remote networks: the list form itself, or `allow` of the mapping form (R-RTG-15). ok is false when the key is neither.
func remoteAllow(z dict) (list []any, ok bool) {
	switch v := get(z, "remote_networks").(type) {
	case []any:
		return v, true
	case dict:
		l, isL := get(v, "allow").([]any)
		return l, isL
	}
	return nil, false
}

// checkRemoteMap validates the `deny` and `learn` keys of the mapping form (R-RTG-15); `allow` is checked as the list form is.
func checkRemoteMap(cfg dict, base string, rd dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	for _, k := range rd.Keys() {
		if ks, _ := k.(string); ks != "allow" && ks != "deny" && ks != "learn" {
			err(base+"."+pystr(k), "unknown key: allow, deny and learn are the keys of remote_networks")
		}
	}
	if has(rd, "deny") {
		dl, isL := get(rd, "deny").([]any)
		if !isL || len(dl) == 0 {
			err(base+".deny", "must be a non-empty list of IPv4 networks")
		}
		for i, e := range dl {
			p := fmt.Sprintf("%s.deny[%d]", base, i)
			res := parseNet4(e)
			switch {
			case res.err != "":
				err(p, res.err)
			default:
				if msg := remoteNetOK(res.v); msg != "" {
					err(p, fmt.Sprintf("%s: %s", res.v, msg))
				}
			}
		}
	}
	if has(rd, "learn") {
		if get(rd, "learn") != "bgp" {
			err(base+".learn", "must be bgp (the only protocol a zone learns remote networks from)")
		} else if rt, _ := get(cfg, "routing").(dict); rt == nil || !bgpEnabled(rt) {
			err(base+".learn", "bgp needs routing.bgp.enabled: there is no BGP to learn from")
		}
	}
	return errs
}

func bgpEnabled(rt dict) bool {
	b, ok := get(rt, "bgp").(dict)
	return ok && truthy(get(b, "enabled"))
}
