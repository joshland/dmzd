// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// The time service (schema v2; Q-TIME-1, docs/spec/time.md R-TIME-1 to R-TIME-12). Three keys, all schema 2 only:
//
//	time.servers            the host's upstream list (R-TIME-2); the service itself cannot be switched off
//	lan[].ntp.enabled       serve NTP to the zone's clients (R-TIME-5), default true
//	lan[].dhcp.ntp_servers  DHCP option 42 written by hand for the zone (R-TIME-8)
//
// Nothing is checked against what the admin does around them (a DNAT of port 123, a hand-set option 42 with the service off): R-TIME-10.

// failoverTZ is a TZ value without spaces, quotes or shell characters: it goes into keepalived's drop-in (R-HA-58).
var failoverTZ = regexp.MustCompile(`^:?[A-Za-z0-9_+,.:<>/-]{1,64}$`)

// timeServerKeys are the keys of a mapping form of a time.servers entry.
var timeServerKeys = []string{"host", "pool", "nts"}

// checkTime is the top-level `time` section.
func checkTime(cfg dict) []string {
	if !has(cfg, "time") {
		return nil
	}
	r := &run{cfg: cfg}
	if !r.v2() {
		return []string{"time: needs schema_version: 2 (R-TIME-1)"}
	}
	t := get(cfg, "time")
	d, ok := t.(dict)
	if !ok {
		if t == nil {
			return nil
		}
		return []string{"time: must be a mapping"}
	}
	for _, k := range d.Keys() {
		switch k {
		case "servers":
		case "tz": // R-HA-58
			if v, ok := get(d, "tz").(string); !ok || !failoverTZ.MatchString(v) || strings.Contains(v, "..") {
				r.err("time.tz", "must be a TZ value: a POSIX rule (UTC0, CET-1CEST,M3.5.0,M10.5.0/3), a zone name (Europe/Berlin) or :/path/to/zonefile")
			} else if e := tzError(v); e != "" { // report-130: the form alone let an unknown zone or a broken rule through to every unit's TZ
				r.err("time.tz", e)
			}
		case "enabled":
			r.err("time.enabled", "the time service cannot be disabled (Q-TIME-1); override the upstream list with time.servers")
		default:
			r.unknownKey("time", k)
		}
	}
	if has(d, "servers") {
		servers, isList := get(d, "servers").([]any)
		if !isList {
			r.err("time.servers", "must be a list")
		}
		for i, s := range servers {
			p := fmt.Sprintf("time.servers[%d]", i)
			switch v := s.(type) {
			case string:
				r.timeHost(p, v)
			case dict:
				r.unknown(p, v, timeServerKeys)
				r.timeHost(p+".host", get(v, "host"))
				for _, k := range []string{"pool", "nts"} {
					if has(v, k) && !isBool(get(v, k)) {
						r.err(p+"."+k, "must be true or false")
					}
				}
			default:
				r.err(p, "must be a host name or address, or a mapping with host, pool, nts")
			}
		}
	}
	return r.errs
}

// timeHost checks one server name: an IP address or a DNS name.
func (r *run) timeHost(path string, v any) {
	s, ok := v.(string)
	if !ok || s == "" {
		r.err(path, "required: a host name or an IP address")
		return
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return
	}
	if !matchStr(reDomain, s) {
		r.err(path, "invalid host name '"+s+"' (lower case letters, digits, hyphens and dots)")
	}
}

// checkNtp is lan.ntp and lan.dhcp.ntp_servers of one zone (R-TIME-5, R-TIME-8).
func (r *run) checkNtp() {
	if !truthy(get(r.cfg, "lan")) {
		return
	}
	if has(r.lan, "ntp") {
		if !r.v2() {
			r.err("lan.ntp", "needs schema_version: 2 (R-TIME-5)")
		} else if n := r.section("lan.ntp", get(r.lan, "ntp")); has(n, "enabled") {
			if !isBool(get(n, "enabled")) {
				r.err("lan.ntp.enabled", "must be true or false")
			}
		}
	}
	if has(r.dhcp, "ntp_servers") {
		if !r.v2() {
			r.err("lan.dhcp.ntp_servers", "needs schema_version: 2 (R-TIME-8)")
			return
		}
		l, ok := get(r.dhcp, "ntp_servers").([]any)
		if !ok || len(l) == 0 {
			r.err("lan.dhcp.ntp_servers", "must be a non-empty list of IPv4 addresses (DHCP option 42 carries addresses, not names)")
			return
		}
		for i, a := range l {
			chk(r, fmt.Sprintf("lan.dhcp.ntp_servers[%d]", i), parseIP4(a))
		}
	}
}
