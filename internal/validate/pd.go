// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strconv"
)

// LAN IPv6 by DHCPv6 prefix delegation (schema v2; Q-FEAT-3, RFC 7084, RFC 8415): the WAN asks the provider for a prefix, each listed LAN zone gets one /64 of it
// at a stable index, and the prefix is announced by router advertisements. systemd-networkd does the protocol work.
//
//	schema_version: 2
//	ipv6_pd:
//	  enabled: true
//	  hint: 56            # the prefix length to ask for, 48 to 63 (default 56)
//	  zones:
//	    lan0: {subnet_id: 0, dns: true}   # by LAN zone name; subnet_id picks the /64 (0 to 2^(64-hint)-1), dns announces this box as the resolver
var pdKeys = []string{"enabled", "hint", "zones"}
var pdZoneKeys = []string{"subnet_id", "dns"}

// lanZoneNames are the zone names of the document's LAN entries, as the model builds them.
func lanZoneNames(cfg dict) []string {
	var lans []any
	if l, ok := get(cfg, "lan").([]any); ok {
		lans = l
	} else {
		lans = []any{get(cfg, "lan")}
	}
	var out []string
	for _, x := range lans {
		d, ok := x.(dict)
		if !ok {
			continue
		}
		if _, link := d.Get("link"); link {
			ifname := pystr(get(d, "link"))
			out = append(out, pystr(getdOr(d, "name", ifname)))
		} else {
			out = append(out, pystr(getdOr(d, "name", "lan0")))
		}
	}
	return out
}

func getdOr(d dict, k string, def any) any {
	if v, ok := d.Get(k); ok {
		return v
	}
	return def
}

func checkPD(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	pv, has := cfg.Get("ipv6_pd")
	if !has {
		return nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err("ipv6_pd", "needs schema_version: 2")
	}
	p, ok := pv.(dict)
	if !ok {
		return append(errs, "ipv6_pd: must be a mapping")
	}
	for _, k := range p.Keys() {
		if !inKeys(pdKeys, k) {
			err("ipv6_pd."+pystr(k), "unknown key")
		}
	}
	if v, ok := p.Get("enabled"); ok && !isBool(v) {
		err("ipv6_pd.enabled", "must be true or false")
	}
	if !truthy(get(p, "enabled")) {
		return errs
	}
	hint := int64(56)
	if v, ok := p.Get("hint"); ok {
		n, isInt := v.(int64)
		if !isInt || n < 48 || n > 63 {
			err("ipv6_pd.hint", "must be an integer from 48 to 63 (the prefix length to ask the provider for)")
		} else {
			hint = n
		}
	}
	if h, ok := get(cfg, "ha").(dict); ok && truthy(get(h, "enabled")) {
		err("ipv6_pd", "is not supported with ha yet (the delegated prefix is bound to one node's DHCPv6 identity)")
	}
	if get(cfg, "wan") != nil {
		if w, ok := get(cfg, "wan").(dict); ok && get(w, "ipv6") != nil {
			err("ipv6_pd", "cannot be combined with wan.ipv6 (the WAN's IPv6 comes from the provider)")
		}
	}
	zv, ok := p.Get("zones")
	zones, isMap := zv.(dict)
	if !ok || !isMap || len(zones.Keys()) == 0 {
		return append(errs, "ipv6_pd.zones: must be a mapping of LAN zone name to {subnet_id, dns}")
	}
	known := lanZoneNames(cfg)
	maxID := int64(1)<<(64-hint) - 1
	seen := map[int64]string{}
	lanDicts := []any{}
	if l, ok := get(cfg, "lan").([]any); ok {
		lanDicts = l
	} else {
		lanDicts = []any{get(cfg, "lan")}
	}
	for _, k := range zones.Keys() {
		name := pystr(k)
		at := "ipv6_pd.zones." + name
		idx := -1
		for i, z := range known {
			if z == name {
				idx = i
			}
		}
		if idx < 0 {
			err(at, "is not a LAN zone of this document")
			continue
		}
		if d, ok := lanDicts[idx].(dict); ok && get(d, "ipv6") != nil {
			err(at, "the zone has its own ipv6 section; use either that or prefix delegation")
		}
		z, ok := zones.Get(k)
		zd, isMap := z.(dict)
		if !ok || !isMap {
			err(at, "must be a mapping with subnet_id")
			continue
		}
		for _, kk := range zd.Keys() {
			if !inKeys(pdZoneKeys, kk) {
				err(at+"."+pystr(kk), "unknown key")
			}
		}
		if v, ok := zd.Get("dns"); ok && !isBool(v) {
			err(at+".dns", "must be true or false")
		}
		n, isInt := get(zd, "subnet_id").(int64)
		switch {
		case !isInt || n < 0 || n > maxID:
			err(at+".subnet_id", "must be an integer from 0 to "+strconv.FormatInt(maxID, 10)+" (a /64 of the delegated /"+strconv.FormatInt(hint, 10)+")")
		case seen[n] != "":
			err(at+".subnet_id", "is already used by zone "+seen[n])
		default:
			seen[n] = name
		}
	}
	return errs
}
