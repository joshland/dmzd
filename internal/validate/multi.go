// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// validateMulti is _validate_multi (4.3): `lan:` given as a list of zones.
func validateMulti(cfg dict, lans []any) []string {
	var errs []string
	add := func(s string) { errs = append(errs, s) }
	if len(lans) == 0 {
		r := &run{cfg: copyWith(cfg, "lan", nil)}
		return append(r.validate(), "lan: needs at least one entry")
	}
	zd := make([]dict, len(lans))
	for i, e := range lans {
		d, ok := e.(dict)
		if !ok {
			return []string{"lan: every entry must be a mapping"}
		}
		zd[i] = d
	}
	zones := zoneNames(cfg)
	for i, z := range zones {
		if !reIfname.MatchString(z) || isReserved(z) {
			add(fmt.Sprintf("lan[%d].name: invalid zone name '%s'", i, z))
		}
	}
	if hasDup(zones) {
		add("lan: zone names must be unique (" + strings.Join(zones, ", ") + ")")
	}
	ha, _ := get(cfg, "ha").(dict)
	if ha != nil && truthy(get(ha, "enabled")) && len(lans) > 1 && !haZonesCover(cfg, zones) { // R-VAL-393: each zone after the first needs its VIPs in ha.vip.zones (R-HA-19)
		add("ha: several LAN zones with HA are not supported yet (ha.vip.lan is one address)")
	}
	bird := false
	for _, z := range zd[1:] {
		if isStr(get(z, "mode"), "bird") {
			bird = true
		}
	}
	if bird || (len(lans) > 1 && isStr(get(zd[0], "mode"), "bird")) {
		add("lan.mode: 'bird' is only supported with a single LAN")
	}

	clean := func(e dict) dict {
		if !has(e, "link") {
			return e
		}
		c := config.NewMap()
		for _, k := range e.Keys() {
			if ks, _ := k.(string); ks == "name" {
				continue
			}
			v, _ := e.Get(k)
			c.Set(k, v)
		}
		return c
	}
	netsOf := func(e dict) []netip.Prefix {
		var out []netip.Prefix
		cands := []any{get(e, "address")}
		sec, _ := iterate(getOr(e, "secondary"))
		cands = append(cands, sec...)
		for _, a := range cands {
			if res := parseIface4(a); res.err == "" {
				out = append(out, res.v.net)
			}
		}
		return out
	}
	var extra, extra6 []claim
	for j := 1; j < len(lans); j++ {
		for _, n := range netsOf(zd[j]) {
			extra = append(extra, claim{"lan zone " + zones[j], n})
		}
	}
	for j := 1; j < len(lans); j++ {
		if l6, ok := get(zd[j], "ipv6").(dict); ok && truthy(get(l6, "prefix")) {
			if res := parseNet6(get(l6, "prefix")); res.err == "" {
				extra6 = append(extra6, claim{"lan zone " + zones[j] + " ipv6", res.v})
			}
		}
	}
	first := &run{cfg: copyWith(cfg, "lan", clean(zd[0])), extraLanNets: extra, zones: zones, zonesSet: true, extraLanV6: extra6, allLans: lans}
	for _, e := range first.validate() {
		add(lanIdx(e, 0))
	}
	for i := 1; i < len(lans); i++ {
		sub := config.NewMap()
		for _, k := range []string{"hostname", "links", "wan", "schema_version"} {
			if has(cfg, k) {
				sub.Set(k, get(cfg, k))
			}
		}
		sub.Set("lan", clean(zd[i]))
		rr := &run{cfg: sub, zones: zones, zonesSet: true}
		for _, e := range rr.validate() {
			if strings.HasPrefix(e, "lan") {
				add(lanIdx(e, i))
			}
		}
	}
	var names []string
	for _, e := range zd {
		if has(e, "link") {
			names = append(names, pystr(get(e, "link")))
		} else {
			names = append(names, pystr(getd(e, "name", "lan0")))
		}
	}
	if hasDup(names) {
		add("lan: two zones use the same interface (" + strings.Join(names, ", ") + ")")
	}
	wan, _ := get(cfg, "wan").(dict)
	if wan == nil {
		wan = emptyDict
	}
	var wname string
	if has(wan, "link") {
		wname = pystr(get(wan, "link"))
	} else {
		wname = pystr(getd(wan, "name", "wan0"))
	}
	for _, n := range names {
		if n == wname {
			add("lan: interface '" + wname + "' is also the WAN")
			break
		}
	}
	fw, _ := get(cfg, "firewall").(dict)
	if fw == nil {
		fw = emptyDict
	}
	// R-FW-38, R-SEC-31 (1): without firewall.allow_lockout, a config no zone of which admits ssh is refused
	if !truthy(get(fw, "allow_lockout")) {
		anySSH := false
		for _, e := range zd {
			var x any
			if l, ok := get(e, "to_local").([]any); ok {
				x = l
			} else {
				x = svcList(get(fw, "lan_to_local"), []any{"ssh"})
			}
			if pyIn("ssh", x) {
				anySSH = true
			}
		}
		if !anySSH {
			add("lan: no zone allows ssh to the box (to_local / firewall.lan_to_local); this could lock you out (set firewall.allow_lockout: true to accept)")
		}
	}
	// drop exact duplicates, keep order
	seen := map[string]bool{}
	var out []string
	for _, e := range errs {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

func copyWith(d dict, key string, v any) dict {
	c := config.NewMap()
	done := false
	for _, k := range d.Keys() {
		x, _ := d.Get(k)
		if ks, _ := k.(string); ks == key {
			x, done = v, true
		}
		c.Set(k, x)
	}
	if !done {
		c.Set(key, v)
	}
	return c
}

// lanIdx rewrites `lan.x: ...` to `lan[i].x: ...` and `lan: ...` to `lan[i]: ...` (R-VAL-10 step 7).
func lanIdx(e string, i int) string {
	switch {
	case strings.HasPrefix(e, "lan."):
		return fmt.Sprintf("lan[%d].%s", i, e[4:])
	case strings.HasPrefix(e, "lan:"):
		return fmt.Sprintf("lan[%d]:%s", i, e[4:])
	}
	return e
}
