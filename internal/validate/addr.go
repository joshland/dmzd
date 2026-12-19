// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
)

func containsPrefix(l []netip.Prefix, p netip.Prefix) bool {
	for _, x := range l {
		if x == p {
			return true
		}
	}
	return false
}

// checkSecondaries is check_secondaries (3.11): the secondary addresses of wan and lan, ha.vip.secondary, and the sets
// the firewall checks use (lanNets, wanIPs, sharedWanIPs).
func (r *run) checkSecondaries() {
	owner := map[netip.Addr]string{}
	known := map[netip.Addr]bool{}
	for _, a := range []*iface{r.wanAddr, r.lanAddr, r.haAddr, r.vipLan, r.vipWan} {
		if a != nil {
			known[a.ip] = true
		}
	}
	own := func(label string, ip netip.Addr) {
		prev := owner[ip]
		if prev == "" && known[ip] {
			prev = "a primary/shared address"
		}
		if prev != "" {
			r.err(label, fmt.Sprintf("%s is already used by %s", ip, prev))
		} else {
			owner[ip] = label
		}
	}

	var lanNets, wanNets []netip.Prefix
	if r.lanAddr != nil {
		lanNets = append(lanNets, r.lanAddr.net)
	}
	if r.wanAddr != nil {
		wanNets = append(wanNets, r.wanAddr.net)
	}
	wanIPs := map[netip.Addr]bool{}
	if r.wanAddr != nil {
		wanIPs[r.wanAddr.ip] = true
	}
	seenClaims := map[string]bool{}
	extra := map[string][]netip.Prefix{}

	for _, z := range []struct {
		zone string
		d    dict
		prim *iface
		maxp int
	}{{"wan", r.wan, r.wanAddr, 30}, {"lan", r.lan, r.lanAddr, 29}} {
		sec := get(z.d, "secondary")
		if sec == nil {
			continue
		}
		list, ok := sec.([]any)
		if !ok {
			r.err(z.zone+".secondary", "must be a list of CIDRs")
			continue
		}
		for i, v := range list {
			lab := fmt.Sprintf("%s.secondary[%d]", z.zone, i)
			a := chkIface(r, lab, parseIface4(v))
			if a == nil {
				continue
			}
			if a.net.Bits() > z.maxp {
				r.err(lab, fmt.Sprintf("prefix must be /%d or larger", z.maxp))
			}
			if a.isNetOrBroadcast() {
				r.err(lab, "is the network/broadcast address")
			}
			own(lab, a.ip)
			if z.zone == "wan" {
				wanIPs[a.ip] = true
			}
			if z.prim != nil && a.net == z.prim.net {
				continue
			}
			key := z.zone + "|" + a.net.String()
			if !seenClaims[key] {
				seenClaims[key] = true
				r.claims = append(r.claims, claim{z.zone + ".secondary", a.net})
				extra[z.zone] = append(extra[z.zone], a.net)
			}
			if z.zone == "lan" {
				lanNets = append(lanNets, a.net)
			} else {
				wanNets = append(wanNets, a.net)
			}
		}
	}

	shared := map[netip.Addr]bool{}
	var vipSecNets []netip.Prefix
	vip, _ := get(r.ha, "vip").(dict)
	if !truthy(get(r.cfg, "ha")) || vip == nil {
		vip = emptyDict
	}
	if r.haOn && get(vip, "secondary") != nil {
		vs, ok := get(vip, "secondary").([]any)
		if !ok {
			r.err("ha.vip.secondary", "must be a list of CIDRs")
		}
		for i, v := range vs {
			lab := fmt.Sprintf("ha.vip.secondary[%d]", i)
			a := chkIface(r, lab, parseIface4(v))
			if a == nil {
				continue
			}
			if !containsPrefix(lanNets, a.net) && !containsPrefix(wanNets, a.net) {
				r.err(lab, a.String()+" is not in any LAN/WAN network configured on this box")
			}
			if a.isNetOrBroadcast() {
				r.err(lab, "is the network/broadcast address")
			}
			own(lab, a.ip)
			vipSecNets = append(vipSecNets, a.net)
			if containsPrefix(wanNets, a.net) {
				shared[a.ip] = true
			}
		}
	}
	if r.haOn {
		for _, zone := range []string{"lan", "wan"} {
			for _, n := range extra[zone] {
				if !containsPrefix(vipSecNets, n) {
					r.err("ha.vip.secondary", fmt.Sprintf("HA needs a shared address in %s (the extra %s network from %s.secondary)", n, upper(zone), zone))
				}
			}
		}
	}
	if r.vipWan != nil {
		shared[r.vipWan.ip] = true
	}
	for _, c := range r.extraLanNets { // the other LAN zones (4.3)
		lanNets = append(lanNets, c.net)
		r.claims = append(r.claims, c)
	}
	for _, e := range listOf(get(r.cfg, "uplinks")) { // R-MWAN-5: an uplink's static address may be named like the WAN's (its rule then names that uplink)
		if d, ok := e.(dict); ok {
			if res := parseIface4(get(d, "address")); res.err == "" {
				wanIPs[res.v.ip] = true
			}
		}
	}
	r.lanNets, r.wanIPs, r.sharedWanIPs = lanNets, wanIPs, shared
}

func upper(s string) string {
	if s == "lan" {
		return "LAN"
	}
	return "WAN"
}
