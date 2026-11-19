// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"math/big"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// routed implements wan.ipv6.tunnel.routed and lan[].ipv6.assign (Q-V6-4, Q-V6-5; R-VAL-445 to R-VAL-448, R-V6-13).
//
//	wan: {ipv6: {mode: tunnel, tunnel: {..., routed: [2001:db8:100::/48, 2001:db8:200::/64]}}}
//	lan: [{ipv6: {assign: 3}}, {ipv6: {prefix: 2001:db8:100:9::/64}}]
//
// The n-th /64 of the routed space (the entries in order, each walked in address order, counting from 0) is the LAN's
// prefix. The slot is a number in the file: stateless, identical on an HA pair, and a slot never moves when another
// zone is added or removed. ExpandRouted checks the section and returns the document with every `assign` replaced by
// the prefix it names, so everything downstream (validation, the model, RA, firewall) sees an explicit prefix.

// lanV6Ref is one LAN's ipv6 mapping with the path its errors are named by.
type lanV6Ref struct {
	path string // lan or lan[i]
	idx  int    // index in the lan list, -1 for a single mapping
	d    dict   // the lan entry
	v6   dict   // its ipv6 mapping
}

func lanV6Refs(cfg dict) []lanV6Ref {
	var out []lanV6Ref
	switch l := get(cfg, "lan").(type) {
	case []any:
		for i, e := range l {
			if d, ok := e.(dict); ok {
				if v6, ok := get(d, "ipv6").(dict); ok {
					out = append(out, lanV6Ref{fmt.Sprintf("lan[%d]", i), i, d, v6})
				}
			}
		}
	case dict:
		if v6, ok := get(l, "ipv6").(dict); ok {
			out = append(out, lanV6Ref{"lan", -1, l, v6})
		}
	}
	return out
}

// slotPrefix is the n-th /64 of the routed prefixes, and the number of /64s there are.
func slotPrefix(routed []netip.Prefix, n *big.Int) (netip.Prefix, *big.Int, bool) {
	total := new(big.Int)
	rest := new(big.Int).Set(n)
	var found netip.Prefix
	ok := false
	for _, p := range routed {
		size := new(big.Int).Lsh(big.NewInt(1), uint(64-p.Bits()))
		if !ok && rest.Cmp(size) < 0 {
			b := p.Addr().As16()
			base := new(big.Int).SetBytes(b[:])
			base.Add(base, new(big.Int).Lsh(rest, 64))
			var out [16]byte
			base.FillBytes(out[:])
			found, ok = netip.PrefixFrom(netip.AddrFrom16(out), 64), true
		}
		rest.Sub(rest, size)
		total.Add(total, size)
	}
	return found, total, ok
}

func prefixList(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

// ExpandRouted checks wan.ipv6.tunnel.routed and every lan ipv6.assign and returns the document with each valid
// assign replaced by its prefix (a LAN whose assign is invalid loses its ipv6 section, so the error is not followed by
// a second, misleading one). The document is returned as given when it uses neither key. It never changes doc.
func ExpandRouted(doc any) (any, []string) {
	cfg, ok := doc.(dict)
	if !ok {
		return doc, nil
	}
	refs := lanV6Refs(cfg)
	var tun dict
	if w, ok := get(cfg, "wan").(dict); ok {
		if w6, ok := get(w, "ipv6").(dict); ok {
			tun, _ = get(w6, "tunnel").(dict)
		}
	}
	hasRouted := tun != nil && has(tun, "routed")
	hasAssign := false
	for _, r := range refs {
		if has(r.v6, "assign") {
			hasAssign = true
		}
	}
	if !hasRouted && !hasAssign {
		return doc, nil
	}
	var errs []string
	add := func(path, text string) { errs = append(errs, path+": "+text) }

	// wan.ipv6.tunnel.routed (R-VAL-445)
	var routed []netip.Prefix
	routedOK := false
	if hasRouted {
		const p = "wan.ipv6.tunnel.routed"
		list, isList := get(tun, "routed").([]any)
		if !isList || len(list) == 0 {
			add(p, "must be a non-empty list of IPv6 prefixes")
		} else {
			routedOK = true
			for i, e := range list {
				pp := fmt.Sprintf("%s[%d]", p, i)
				res := parseNet6(e)
				if res.err != "" {
					add(pp, res.err)
					routedOK = false
					continue
				}
				n := res.v
				switch {
				case n.Bits() < 16 || n.Bits() > 64:
					add(pp, n.String()+" must be a /64 or shorter, at least a /16 (a /48 or a /64 from the broker)")
					routedOK = false
				case bothEnds(n, netip.Addr.IsLinkLocalUnicast) || bothEnds(n, netip.Addr.IsMulticast) || bothEnds(n, netip.Addr.IsLoopback):
					add(pp, "must be a global or unique-local prefix")
					routedOK = false
				default:
					for j, q := range routed {
						if q.Overlaps(n) {
							add(pp, fmt.Sprintf("%s overlaps %s[%d] %s", n, p, j, q))
							routedOK = false
						}
					}
					if c := parseIface6(get(tun, "client_ipv6")); c.err == "" && c.v.net.Overlaps(n) {
						add(pp, fmt.Sprintf("%s overlaps wan.ipv6.tunnel.client_ipv6 %s (the tunnel's own /64 is not routed space)", n, c.v.net))
						routedOK = false
					}
					routed = append(routed, n)
				}
			}
		}
	}

	// the LANs (R-VAL-446, R-VAL-447)
	type taken struct {
		label string
		net   netip.Prefix
	}
	var used []taken
	resolved := map[int]netip.Prefix{}
	drop := map[int]bool{}
	for _, r := range refs { // explicit prefixes first: an assigned slot is checked against all of them, whatever the order
		if truthy(get(r.v6, "prefix")) && !has(r.v6, "assign") {
			if res := parseNet6(get(r.v6, "prefix")); res.err == "" {
				used = append(used, taken{r.path + ".ipv6.prefix", res.v})
			}
		}
	}
	for _, r := range refs {
		pp := r.path + ".ipv6"
		hasPre, hasAss := truthy(get(r.v6, "prefix")), has(r.v6, "assign")
		if hasPre {
			if res := parseNet6(get(r.v6, "prefix")); res.err == "" {
				if routedOK {
					in := false
					for _, q := range routed {
						if q.Bits() <= res.v.Bits() && q.Contains(res.v.Addr()) {
							in = true
						}
					}
					if !in {
						add(pp+".prefix", fmt.Sprintf("%s is not inside wan.ipv6.tunnel.routed (%s)", res.v, prefixList(routed)))
					}
				}
			}
		}
		switch {
		case hasAss && hasPre:
			add(pp+".assign", "use prefix or assign, not both")
			drop[r.idx] = true
		case hasAss:
			n, isInt := asBig(get(r.v6, "assign"))
			switch {
			case !isInt || n.Sign() < 0 || n.Cmp(big.NewInt(65535)) > 0:
				add(pp+".assign", "an integer 0-65535")
				drop[r.idx] = true
			case !hasRouted:
				add(pp+".assign", "needs wan.ipv6.tunnel.routed (the /64 is the n-th of the routed prefixes)")
				drop[r.idx] = true
			case !routedOK:
				drop[r.idx] = true // the routed error stands for it
			default:
				p, total, in := slotPrefix(routed, n)
				if !in {
					add(pp+".assign", fmt.Sprintf("%s is beyond wan.ipv6.tunnel.routed (%s /64 slots, 0-%s)", n, total, new(big.Int).Sub(total, big.NewInt(1))))
					drop[r.idx] = true
				} else {
					resolved[r.idx] = p
					for _, u := range used {
						if u.net.Overlaps(p) {
							add(pp+".assign", fmt.Sprintf("%s (%s) overlaps %s %s", n, p, u.label, u.net))
						}
					}
					used = append(used, taken{pp + ".assign", p})
				}
			}
		case !hasPre && routedOK:
			add(pp+".prefix", "required (an explicit /64 inside wan.ipv6.tunnel.routed, or assign: <n>)")
		}
	}
	// the assigned prefixes against route destinations (R-VAL-448)
	for _, r := range refs {
		p, ok := resolved[r.idx]
		if !ok {
			continue
		}
		for j, e := range listOf(get(cfg, "routes")) {
			if rd, ok := e.(dict); ok {
				if res := parseNet6(get(rd, "to")); res.err == "" && res.v.Overlaps(p) {
					add(r.path+".ipv6.assign", fmt.Sprintf("%s (%s) overlaps routes[%d].to %s", pystr(get(r.v6, "assign")), p, j, res.v))
				}
			}
		}
	}
	if !hasAssign {
		return doc, errs
	}

	// the expanded copy
	rewrite := func(d dict, idx int) dict {
		v6, _ := get(d, "ipv6").(dict)
		if v6 == nil || !has(v6, "assign") {
			return d
		}
		if drop[idx] {
			c := config.NewMap()
			for _, k := range d.Keys() {
				if k != "ipv6" {
					x, _ := d.Get(k)
					c.Set(k, x)
				}
			}
			return c
		}
		nv := config.NewMap()
		nv.Set("prefix", resolved[idx].String())
		for _, k := range v6.Keys() {
			if k != "assign" {
				x, _ := v6.Get(k)
				nv.Set(k, x)
			}
		}
		return copyWith(d, "ipv6", nv)
	}
	switch l := get(cfg, "lan").(type) {
	case []any:
		nl := make([]any, len(l))
		for i, e := range l {
			nl[i] = e
			if d, ok := e.(dict); ok {
				nl[i] = rewrite(d, i)
			}
		}
		return copyWith(cfg, "lan", nl), errs
	case dict:
		return copyWith(cfg, "lan", rewrite(l, -1)), errs
	}
	return doc, errs
}
