// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"strings"
)

// The admin's BGP vocabulary (R-RTG-15, R-RTG-16; Q-RTG-7 option B): routing.prefix_sets and the neighbors' accept and announce.

var bgpAnnounceWords = []string{"any", "none", "connected", "static", "learned"}

func isAnnounceWord(s string) bool {
	for _, w := range bgpAnnounceWords {
		if w == s {
			return true
		}
	}
	return false
}

// checkPrefixSets validates routing.prefix_sets: a mapping of names to non-empty lists of canonical IPv4 networks.
func checkPrefixSets(d dict, err rtgErr) {
	v, ok := d.Get("prefix_sets")
	if !ok {
		return
	}
	ps, isD := v.(dict)
	if !isD {
		err("routing.prefix_sets", "must be a mapping of names to lists of IPv4 networks")
		return
	}
	for _, k := range ps.Keys() {
		name, _ := k.(string)
		p := "routing.prefix_sets." + pystr(k)
		switch {
		case !routingNameRe.MatchString(name):
			err(p, "the name is letters, digits, '_' and '-'")
		case isAnnounceWord(name):
			err(p, "the name is a keyword of accept and announce")
		}
		list, isL := get(ps, name).([]any)
		if !isL || len(list) == 0 {
			err(p, "must be a non-empty list of IPv4 networks")
			continue
		}
		for i, e := range list {
			if res := parseNet4(e); res.err != "" {
				err(fmt.Sprintf("%s[%d]", p, i), res.err)
			}
		}
	}
}

// prefixSetsOf reads the valid entries of routing.prefix_sets.
func prefixSetsOf(d dict) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	ps, _ := get(d, "prefix_sets").(dict)
	if ps == nil {
		return out
	}
	for _, k := range ps.Keys() {
		name, _ := k.(string)
		for _, e := range listOf(get(ps, name)) {
			if res := parseNet4(e); res.err == "" {
				out[name] = append(out[name], res.v)
			}
		}
	}
	return out
}

// zoneBound is a LAN zone's allow and deny sets of remote_networks.
func zoneBound(cfg dict, zone string) (allow, deny []netip.Prefix) {
	for _, l := range lanDicts(cfg) {
		if zoneOfDict(l).name != zone {
			continue
		}
		al, _ := remoteAllow(l)
		for _, e := range al {
			if res := parseNet4(e); res.err == "" {
				allow = append(allow, res.v)
			}
		}
		if rd, ok := get(l, "remote_networks").(dict); ok {
			for _, e := range listOf(get(rd, "deny")) {
				if res := parseNet4(e); res.err == "" {
					deny = append(deny, res.v)
				}
			}
		}
	}
	return
}

// listEntries reads accept or announce as a list of strings (a single string is a list of one); ok is false for any other shape.
func listEntries(v any) (out []string, ok bool) {
	if s, isS := v.(string); isS {
		return []string{s}, true
	}
	l, isL := v.([]any)
	if !isL {
		return nil, false
	}
	for _, e := range l {
		s, isS := e.(string)
		if !isS {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// checkBGPAcceptAnnounce validates accept and announce of one neighbor (R-RTG-16) and holds accept to the bound of the zone the session arrives on (R-RTG-15).
func checkBGPAcceptAnnounce(cfg dict, err rtgErr, p string, nd dict, sets map[string][]netip.Prefix, attached bgpAttach) {
	_, hasAnn := nd.Get("announce")
	if hasAnn {
		if _, has := nd.Get("redistribute"); has {
			err(p+".announce", "is not given together with redistribute: redistribute is the older name of announce")
		}
		if _, has := nd.Get("export"); has {
			err(p+".announce", "is not given together with export: the export filter says what is announced")
		}
	}
	if v, ok := nd.Get("announce"); ok {
		entries, isL := listEntries(v)
		if !isL {
			err(p+".announce", "must be a list of prefixes, prefix_sets names, any, none, connected, static or learned")
		}
		for i, e := range entries {
			ep := fmt.Sprintf("%s.announce[%d]", p, i)
			if isAnnounceWord(e) {
				if e == "none" && len(entries) > 1 {
					err(ep, "none is given alone")
				}
				continue
			}
			if _, isSet := sets[e]; isSet {
				continue
			}
			if res := parseNet4(e); res.err != "" {
				err(ep, fmt.Sprintf("%q is neither a prefix (%s), a routing.prefix_sets name nor one of any, none, connected, static, learned", e, res.err))
			}
		}
	}
	v, ok := nd.Get("accept")
	if !ok {
		return
	}
	entries, isL := listEntries(v)
	if !isL {
		err(p+".accept", "must be a list of prefixes, prefix_sets names, any or none")
		return
	}
	var zone string
	if via, _ := get(nd, "via").(string); via != "" && via != "wan" {
		zone = via
	} else if a := parseAddr(get(nd, "address")); a.err == "" && a.v.Is4() && via != "wan" {
		zone = attached(a.v)
	}
	allow, deny := zoneBound(cfg, zone)
	overlap, nNets := false, 0
	for i, e := range entries {
		ep := fmt.Sprintf("%s.accept[%d]", p, i)
		var nets []netip.Prefix
		switch {
		case e == "any" || e == "none":
			if len(entries) > 1 {
				err(ep, e+" is given alone")
			}
			continue
		case e == "connected" || e == "static" || e == "learned":
			err(ep, e+" is for announce: accept names prefixes, prefix_sets names, any or none")
			continue
		case sets[e] != nil:
			nets = sets[e]
		default:
			res := parseNet4(e)
			if res.err != "" {
				err(ep, fmt.Sprintf("%q is neither a prefix (%s) nor a routing.prefix_sets name", e, res.err))
				continue
			}
			nets = []netip.Prefix{res.v}
		}
		for _, n := range nets {
			// Q-RTG-8: accept is a loss limiter under the zone's allow set: an entry wider than it is narrowed to it and one that overlaps none of it
			// matches nothing on this zone (both a note, model.NarrowToBound); only a list in which nothing overlaps is refused, below
			if len(allow) > 0 && (insideAny(allow, n) || holdsAny(n, allow)) {
				overlap = true
			}
			if len(allow) > 0 {
				nNets++
			}
			if d, in := containingAny(deny, n); in {
				err(ep, fmt.Sprintf("%s is inside %s, which zone %s denies in remote_networks: deny beats allow", n, d, zone))
			}
		}
	}
	if nNets > 0 && !overlap {
		err(p+".accept", fmt.Sprintf("no entry overlaps the remote_networks allow set of zone %s (%s): the neighbor would be believed for nothing; use accept: none to say so", zone, joinNets(allow)))
	}
}

func insideAny(set []netip.Prefix, n netip.Prefix) bool { _, ok := containingAny(set, n); return ok }

// holdsAny says whether n holds a prefix of set (the same network or a longer one inside it): Q-RTG-8, an accept entry wider than the zone's bound.
func holdsAny(n netip.Prefix, set []netip.Prefix) bool {
	for _, s := range set {
		if n.Bits() <= s.Bits() && n.Contains(s.Addr()) {
			return true
		}
	}
	return false
}

// containingAny finds a prefix of set that holds n (n is the same network or inside it).
func containingAny(set []netip.Prefix, n netip.Prefix) (netip.Prefix, bool) {
	for _, s := range set {
		if s.Bits() <= n.Bits() && s.Contains(n.Addr()) {
			return s, true
		}
	}
	return netip.Prefix{}, false
}

func joinNets(l []netip.Prefix) string {
	var s []string
	for _, p := range l {
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}
