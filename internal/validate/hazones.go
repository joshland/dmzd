// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
)

// haZoneKeys is the zone names ha.vip.zones names, in the order written, and whether the key is a mapping at all (R-VAL-444).
func haZoneMap(cfg dict) (m dict, present bool) {
	ha, _ := get(cfg, "ha").(dict)
	if ha == nil || !truthy(get(ha, "enabled")) {
		return nil, false
	}
	vip, _ := get(ha, "vip").(dict)
	if vip == nil || !has(vip, "zones") {
		return nil, false
	}
	m, _ = get(vip, "zones").(dict)
	return m, true
}

// haZonesCover says whether every zone after the first has an entry in ha.vip.zones (R-HA-19): the condition for HA with several zones.
func haZonesCover(cfg dict, zones []string) bool {
	m, present := haZoneMap(cfg)
	if !present || m == nil {
		return false
	}
	for _, z := range zones[1:] {
		if !has(m, z) {
			return false
		}
	}
	return true
}

// checkHAZones validates ha.vip.zones (R-VAL-444, R-CFG-54, Q-HA-30): the VIPs of the zones after the first. A zone after the first without an entry is the
// refusal of R-VAL-393, raised in validateMulti.
func checkHAZones(cfg dict) []string {
	m, present := haZoneMap(cfg)
	if !present {
		return nil
	}
	if !isV2(cfg) {
		return []string{"ha.vip.zones: needs schema_version: 2 (R-CFG-54)"}
	}
	if m == nil {
		return []string{"ha.vip.zones: must be a mapping"}
	}
	var errs []string
	zs := relayZones(cfg)
	type zone struct {
		name string
		rz   routeZone
	}
	var zones []zone
	for _, z := range zs {
		rz := zoneOfDict(z.d)
		zones = append(zones, zone{rz.name, rz})
	}
	seen := map[netip.Addr]bool{}
	ha, _ := get(cfg, "ha").(dict)
	vip, _ := get(ha, "vip").(dict)
	for _, k := range []string{"lan", "wan"} {
		if res := parseIface4(get(vip, k)); res.err == "" {
			seen[res.v.ip] = true
		}
	}
	for _, s := range listOf(get(vip, "secondary")) {
		if res := parseIface4(s); res.err == "" {
			seen[res.v.ip] = true
		}
	}
	for _, key := range m.Keys() {
		name, _ := key.(string)
		path := "ha.vip.zones." + name
		idx := -1
		for i, z := range zones {
			if z.name == name {
				idx = i
			}
		}
		switch {
		case idx < 0:
			errs = append(errs, path+": no such zone")
			continue
		case idx == 0:
			errs = append(errs, path+": the first zone (its VIP is ha.vip.lan)")
			continue
		}
		v, _ := m.Get(key)
		list, ok := v.([]any)
		if !ok {
			errs = append(errs, path+": must be a list of addresses with prefix")
			continue
		}
		if len(list) == 0 {
			errs = append(errs, path+": needs at least one VIP")
			continue
		}
		rz := zones[idx].rz
		for i, e := range list {
			p := fmt.Sprintf("%s[%d]", path, i)
			res := parseIface4(e)
			if res.err != "" {
				errs = append(errs, p+": "+res.err)
				continue
			}
			in := false
			for _, n := range rz.nets {
				if n.Contains(res.v.ip) {
					in = true
				}
			}
			switch {
			case !in:
				errs = append(errs, fmt.Sprintf("%s: %s is not in a network of zone %s", p, pystr(e), name))
			case containsAddr(rz.addrs, res.v.ip):
				errs = append(errs, fmt.Sprintf("%s: %s is the node's own address in the zone", p, res.v.ip))
			case seen[res.v.ip]:
				errs = append(errs, fmt.Sprintf("%s: %s is a VIP twice", p, res.v.ip))
			}
			seen[res.v.ip] = true
		}
	}
	return errs
}

func containsAddr(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}
