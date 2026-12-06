// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// checkDNS is check_dns (3.19): the box-wide dns section. It runs on the raw document.
// R-CFG-28: the dns section
func checkDNS(cfg dict) []string {
	dv := get(cfg, "dns")
	if dv == nil {
		return nil
	}
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	d, ok := dv.(dict)
	if !ok {
		return []string{"dns: must be a mapping"}
	}
	keys := func(path string, v any, allowed []string) dict {
		vd, ok := v.(dict)
		if !ok {
			err(path, "must be a mapping")
			return emptyDict
		}
		for _, k := range vd.Keys() {
			if !inKeys(allowed, k) {
				err(path+"."+pystr(k), "unknown key")
			}
		}
		return vd
	}
	orEmpty := func(v any) any {
		if !truthy(v) {
			return emptyDict
		}
		return v
	}
	parseAddrs := func(path string, a any) {
		if res := parseAddr(a); res.err != "" {
			err(path, res.err)
		}
	}

	keys("dns", d, []string{"upstream", "overrides", "log", "deny_names"})
	up := keys("dns.upstream", orEmpty(get(d, "upstream")), []string{"mode", "servers", "dnssec"})
	umode := getd(up, "mode", "recurse")
	if !isStr(umode, "recurse", "forward") {
		err("dns.upstream.mode", "must be 'recurse' or 'forward'")
	}
	var servers []any
	if sv := get(up, "servers"); truthy(sv) {
		l, ok := sv.([]any)
		if !ok {
			err("dns.upstream.servers", "must be a list of addresses")
		}
		servers = l
	}
	for i, a := range servers {
		parseAddrs(fmt.Sprintf("dns.upstream.servers[%d]", i), a)
	}
	if isStr(get(up, "mode"), "forward") && len(servers) == 0 {
		err("dns.upstream.servers", "needed with mode forward")
	}
	if len(servers) > 0 && !isStr(umode, "forward") {
		err("dns.upstream.servers", "only used with mode forward")
	}
	if !isStr(getd(up, "dnssec", "validate"), "validate", "off") {
		err("dns.upstream.dnssec", "must be 'validate' or 'off'")
	}
	lg := keys("dns.log", orEmpty(get(d, "log")), []string{"retain"})
	if has(lg, "retain") && !matchStr(reRetain, get(lg, "retain")) {
		err("dns.log.retain", "use a number of days or hours, e.g. 14d or 48h")
	}

	// R-DNSN-12 (3): dns.deny_names are extra labels no LAN client may claim through DHCP.
	if dn := get(d, "deny_names"); dn != nil {
		l, ok := dn.([]any)
		if !ok {
			err("dns.deny_names", "must be a list of DNS labels")
		}
		for i, v := range l {
			if !matchStr(reHostname, v) {
				err(fmt.Sprintf("dns.deny_names[%d]", i), "must be one lower-case DNS label, e.g. printer")
			}
		}
	}

	zoneSet := map[string]bool{}
	for _, z := range zoneNames(cfg) {
		zoneSet[z] = true
	}
	var zones []string
	for z := range zoneSet {
		zones = append(zones, z)
	}
	sort.Strings(zones)

	tunnels := map[string][]netip.Prefix{}
	if vpn, ok := get(cfg, "vpn").(dict); ok {
		for _, nsk := range vpn.Keys() {
			nsV, _ := vpn.Get(nsk)
			ns, ok := nsV.(dict)
			if !ok {
				continue
			}
			tl, _ := get(ns, "tunnels").([]any)
			for _, tv := range tl {
				t, ok := tv.(dict)
				if !ok || !truthy(get(t, "name")) {
					continue
				}
				var nets []netip.Prefix
				peers, _ := get(t, "peers").([]any)
				for _, pv := range peers {
					peer, ok := pv.(dict)
					if !ok {
						continue
					}
					var vals []any
					if ip := get(peer, "ip"); truthy(ip) {
						vals = append(vals, pystr(ip)+"/32")
					}
					switch rp := get(peer, "remote_prefixes").(type) {
					case []any, string, dict:
						items, _ := iterate(rp)
						vals = append(vals, items...)
					}
					for _, v := range vals {
						if !truthy(v) {
							continue
						}
						if p, e := parseNetAny(pystrip(pystr(v)), false); e == "" {
							nets = append(nets, p)
						}
					}
				}
				tunnels[pystr(get(t, "name"))] = nets
			}
		}
	}

	name := func(path string, v any) string {
		if nonstr(v) {
			err(path, mustBeString)
			return "."
		}
		// R-CFG-35: trailing dots removed, lower-cased
		s := strings.ToLower(strings.TrimRight(pystr(v), "."))
		if !reDomain.MatchString(s) {
			err(path, "invalid domain name '"+s+"'")
		}
		return s + "."
	}
	only := func(path string, e dict) {
		o := get(e, "only")
		if o == nil {
			return
		}
		l, ok := o.([]any)
		if !ok || len(l) == 0 {
			err(path+".only", "a list of LAN zone names")
			return
		}
		for _, z := range l {
			if s, isS := z.(string); !isS || !zoneSet[s] {
				err(path+".only", "no LAN zone '"+pystr(z)+"' (zones: "+strings.Join(zones, ", ")+")")
			}
		}
	}

	ov := keys("dns.overrides", orEmpty(get(d, "overrides")), []string{"hosts", "zones"})
	var hosts, zlist []any
	if hv := get(ov, "hosts"); truthy(hv) {
		l, ok := hv.([]any)
		if !ok {
			err("dns.overrides.hosts", "must be a list")
		}
		hosts = l
	}
	if zv := get(ov, "zones"); truthy(zv) {
		l, ok := zv.([]any)
		if !ok {
			err("dns.overrides.zones", "must be a list")
		}
		zlist = l
	}
	var blocked, seenZones []string
	zoneKeys := []string{"zone", "forward", "via", "source", "action", "address", "only", "on_failure"}
	for i, ev := range zlist {
		p := fmt.Sprintf("dns.overrides.zones[%d]", i)
		e := keys(p, ev, zoneKeys)
		if !has(e, "zone") {
			err(p+".zone", "required")
			continue
		}
		z := name(p+".zone", get(e, "zone"))
		for _, s := range seenZones {
			if s == z {
				err(p+".zone", "'"+z+"' is listed twice")
				break
			}
		}
		seenZones = append(seenZones, z)
		// R-DNS-16
		hasFwd, hasAct := has(e, "forward"), has(e, "action")
		if hasFwd == hasAct {
			err(p, "exactly one of forward and action")
		}
		if hasFwd {
			f := get(e, "forward")
			fl, isList := f.([]any)
			if !isList || len(fl) == 0 {
				err(p+".forward", "a list of server addresses")
			} else {
				for j, a := range fl {
					parseAddrs(fmt.Sprintf("%s.forward[%d]", p, j), a)
				}
			}
			via, hasVia := get(e, "via"), has(e, "via")
			viaNets, viaKnown := tunnels[pystr(via)]
			if _, isS := via.(string); !isS {
				viaKnown = false
			}
			if hasVia && !viaKnown {
				err(p+".via", "no tunnel '"+pystr(via)+"'")
			} else if hasVia && isList {
				for j, a := range fl {
					res := parseAddr(a)
					if res.err != "" {
						continue
					}
					found := false
					for _, n := range viaNets {
						if inNet(n, res.v) {
							found = true
						}
					}
					if !found {
						err(fmt.Sprintf("%s.forward[%d]", p, j), fmt.Sprintf("%s is not behind tunnel '%s' (a peer address or one of its remote_prefixes)", pystr(a), pystr(via)))
					}
				}
			}
			if has(e, "source") {
				if !hasVia {
					err(p+".source", "only with via")
				}
				parseAddrs(p+".source", get(e, "source"))
			}
			if !isStr(getd(e, "on_failure", "servfail"), "servfail", "recurse") {
				err(p+".on_failure", "must be 'servfail' or 'recurse'")
			}
			if has(e, "address") {
				err(p+".address", "only with action address")
			}
		} else {
			act := get(e, "action")
			if !isStr(act, "nxdomain", "refuse", "address") {
				err(p+".action", "one of nxdomain, refuse, address")
			}
			if isStr(act, "address") {
				parseAddrs(p+".address", get(e, "address"))
			} else if has(e, "address") {
				err(p+".address", "only with action address")
			}
			for _, k := range []string{"via", "on_failure", "source"} {
				if has(e, k) {
					err(p+"."+k, "only with forward")
				}
			}
			if isStr(act, "nxdomain", "refuse") {
				blocked = append(blocked, z)
			}
		}
		only(p, e)
	}
	var seen []string
	for i, ev := range hosts {
		p := fmt.Sprintf("dns.overrides.hosts[%d]", i)
		e := keys(p, ev, []string{"name", "address", "only"})
		if !has(e, "name") {
			err(p+".name", "required")
			continue
		}
		n := name(p+".name", get(e, "name"))
		var addrs []any
		if l, ok := get(e, "address").([]any); ok {
			addrs = l
		} else {
			addrs = []any{get(e, "address")}
		}
		if len(addrs) == 1 && addrs[0] == nil {
			err(p+".address", "required")
		}
		for _, a := range addrs {
			if a == nil {
				continue
			}
			parseAddrs(p+".address", a)
		}
		for _, s := range seen {
			if s == n {
				err(p+".name", "'"+n+"' is listed twice (give one entry several addresses)")
				break
			}
		}
		seen = append(seen, n)
		for _, b := range blocked {
			if n == b || strings.HasSuffix(n, "."+b) {
				err(p+".name", "'"+n+"' lies under a blocked zone")
				break
			}
		}
		only(p, e)
	}
	return errs
}
