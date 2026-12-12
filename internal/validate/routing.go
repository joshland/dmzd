// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Internal routing (schema v2; docs/dev/design/routing-nat-v2.md S3, Q-FEAT-5): OSPF on the LAN zones, the static protocol for the S1 routes,
// and named filters. The shape is the one of the design:
//
//	schema_version: 2
//	routing:
//	  router_id: 10.20.0.1          # IPv4; default: the first LAN address
//	  static: {export_routes: true} # S1 routes go to BIRD's static protocol (default false)
//	  ospf:
//	    enabled: true
//	    version: 2                  # 2 (IPv4) or 3 (IPv6)
//	    areas:
//	      - id: 0                   # 0 or a dotted id; area 0 is required
//	        interfaces:
//	          - {name: lan0, type: broadcast, cost: 10, hello: 10, dead: 40, passive: false,
//	             auth: {type: md5, key_id: 1, key_file: /etc/dmz/ospf/lan0.key}}
//	    import: internal-in         # a filter name; default: accept all
//	    export: internal-out
//	  filters:
//	    - name: internal-in
//	      default: reject           # accept | reject, when no rule matches (default reject)
//	      rules:
//	        - {match: 10.0.0.0/8, or_longer: true, action: accept}
//	        - {source: ospf, action: accept}
//	        - {set: {preference: 150, ospf_metric: 20}, action: accept}
var (
	routingKeys       = []string{"router_id", "static", "ospf", "bgp", "filters", "prefix_sets"}
	routingStaticKeys = []string{"export_routes"}
	ospfKeys          = []string{"enabled", "version", "areas", "import", "export"}
	ospfAreaKeys      = []string{"id", "interfaces"}
	ospfIfaceKeys     = []string{"name", "type", "cost", "hello", "dead", "passive", "auth"}
	ospfAuthKeys      = []string{"type", "key_id", "key_file"}
	routingFilterKeys = []string{"name", "default", "rules"}
	filterRuleKeys    = []string{"match", "or_longer", "ge", "le", "source", "set", "action"}
	filterSetKeys     = []string{"preference", "ospf_metric", "local_pref", "med", "next_hop"}
	ospfTypes         = []string{"broadcast", "ptp", "nbma", "ptmp", "stub"}
	filterSources     = []string{"ospf", "static", "device", "bgp"}
	filterVerdicts    = []string{"accept", "reject"}
	routingNameRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// rtgErr reports one error at a path of the routing section.
type rtgErr func(path, text string)

// rtgUnknown is one error per key of d that allowed does not name (R-RTG-1).
func rtgUnknown(err rtgErr, p string, d dict, allowed []string) {
	for _, k := range d.Keys() {
		if !inKeys(allowed, k) {
			err(p+"."+pystr(k), "unknown key")
		}
	}
}

// rtgInt checks an integer key of d when present: from lo to hi.
func rtgInt(err rtgErr, p string, d dict, key string, lo, hi int64) {
	v, ok := d.Get(key)
	if !ok {
		return
	}
	if n, isInt := v.(int64); !isInt || n < lo || n > hi {
		err(p+"."+key, fmt.Sprintf("must be an integer from %d to %d", lo, hi))
	}
}

// inStrings reports whether v is a string of the allowed list.
func inStrings(allowed []string, v any) bool {
	s, ok := v.(string)
	return ok && inKeys(allowed, s)
}

// lanDicts are the LAN zones as mappings (one for `lan:` as a mapping, one per entry for a list).
func lanDicts(cfg dict) []dict {
	switch l := get(cfg, "lan").(type) {
	case []any:
		var out []dict
		for _, e := range l {
			if d, ok := e.(dict); ok {
				out = append(out, d)
			}
		}
		return out
	case dict:
		return []dict{l}
	}
	return nil
}

// rtgIfaceNames are the names an OSPF interface may name (R-RTG-1): the WAN, the LAN zones, the links, and ha0 when HA is on. The value
// tells whether the interface carries IPv6 (version 3 needs one).
func rtgIfaceNames(cfg dict) map[string]bool {
	out := map[string]bool{}
	if w, ok := get(cfg, "wan").(dict); ok {
		out[pystr(getd(w, "name", getd(w, "link", "wan0")))] = has(w, "ipv6")
	}
	for _, l := range lanDicts(cfg) {
		out[zoneOfDict(l).name] = has(l, "ipv6")
	}
	for _, l := range listOf(get(cfg, "links")) {
		if d, ok := l.(dict); ok && has(d, "name") {
			out[pystr(get(d, "name"))] = false
		}
	}
	if h, ok := get(cfg, "ha").(dict); ok && truthy(get(h, "enabled")) {
		out["ha0"] = false
	}
	return out
}

// rtgArea is an area id: an integer 0 or more, or a dotted IPv4 id. It returns the id as text.
func rtgArea(v any) (string, bool) {
	switch x := v.(type) {
	case int64:
		return strconv.FormatInt(x, 10), x >= 0
	case string:
		a, err := netip.ParseAddr(x)
		return x, err == nil && a.Is4() && a.String() == x
	}
	return "", false
}

// checkRouting validates the `routing` section (R-RTG-1, R-RTG-3).
func checkRouting(cfg dict) []string {
	rv, present := cfg.Get("routing")
	if !present {
		return nil
	}
	var errs []string
	err := func(p, text string) { errs = append(errs, p+": "+text) }
	if !isV2(cfg) {
		err("routing", "needs schema_version: 2")
	}
	d, ok := rv.(dict)
	if !ok {
		return append(errs, "routing: must be a mapping")
	}
	rtgUnknown(err, "routing", d, routingKeys)

	if v, ok := d.Get("router_id"); ok {
		if res := parseAddr(v); res.err != "" || !res.v.Is4() {
			err("routing.router_id", "must be an IPv4 address")
		} else if b, isB := get(cfg, "bird").(dict); isB && has(b, "router_id") && parseAddr(get(b, "router_id")).v != res.v {
			err("routing.router_id", "must equal bird.router_id: BIRD has one router id")
		}
	}
	if v, ok := d.Get("static"); ok {
		if sd, isD := v.(dict); !isD {
			err("routing.static", "must be a mapping")
		} else {
			rtgUnknown(err, "routing.static", sd, routingStaticKeys)
			if e, ok := sd.Get("export_routes"); ok && !isBool(e) {
				err("routing.static.export_routes", "must be true or false")
			}
		}
	}

	filters := checkRoutingFilters(d, err)
	checkOSPF(cfg, d, err, filters)
	checkPrefixSets(d, err)
	checkBGP(cfg, d, err, filters)
	return errs
}

// checkRoutingFilters validates routing.filters and returns them by name (R-RTG-1: unique names, rules, verdicts).
func checkRoutingFilters(d dict, err rtgErr) map[string]dict {
	filters := map[string]dict{}
	list, ok := getd(d, "filters", []any{}).([]any)
	if !ok {
		err("routing.filters", "must be a list")
		return filters
	}
	idents := map[string]bool{}
	for i, e := range list {
		p := fmt.Sprintf("routing.filters[%d]", i)
		fd, ok := e.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		rtgUnknown(err, p, fd, routingFilterKeys)
		name, isStr := get(fd, "name").(string)
		switch {
		case !isStr || !routingNameRe.MatchString(name):
			err(p+".name", "required: letters, digits, '_' and '-'")
			continue
		case filters[name] != nil:
			err(p+".name", "duplicate filter name "+name)
			continue
		case idents[birdIdentOf(name)]:
			err(p+".name", "clashes with another filter once '-' is read as '_' (the BIRD symbol)")
		}
		filters[name] = fd
		idents[birdIdentOf(name)] = true
		if v, ok := fd.Get("default"); ok && !inStrings(filterVerdicts, v) {
			err(p+".default", "must be accept or reject")
		}
		rules, isList := getd(fd, "rules", []any{}).([]any)
		if !isList {
			err(p+".rules", "must be a list")
			continue
		}
		for j, re := range rules {
			checkFilterRule(err, fmt.Sprintf("%s.rules[%d]", p, j), re)
		}
	}
	return filters
}

// birdIdentOf is the BIRD symbol of a filter name: anything but [A-Za-z0-9_] becomes '_'.
func birdIdentOf(name string) string {
	return regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(name, "_")
}

// checkFilterRule validates one rule: a canonical prefix, a source, a set and an action (R-RTG-1).
func checkFilterRule(err rtgErr, p string, re any) {
	rd, ok := re.(dict)
	if !ok {
		err(p, "must be a mapping")
		return
	}
	rtgUnknown(err, p, rd, filterRuleKeys)
	_, hasMatch := rd.Get("match")
	if hasMatch {
		if !hasStr(get(rd, "match")) {
			err(p+".match", "must be a network such as 10.0.0.0/8")
		} else if _, msg := parseNetAny(pystrip(pystr(get(rd, "match"))), true); msg != "" {
			err(p+".match", msg)
		}
	}
	if v, ok := rd.Get("or_longer"); ok {
		if !isBool(v) {
			err(p+".or_longer", "must be true or false")
		} else if !hasMatch {
			err(p+".or_longer", "needs match")
		}
	}
	checkFilterRange(err, p, rd, hasMatch)
	if v, ok := rd.Get("source"); ok && !inStrings(filterSources, v) {
		err(p+".source", "must be one of ospf, static, device, bgp")
	}
	if v, ok := rd.Get("set"); ok {
		if sd, isD := v.(dict); !isD {
			err(p+".set", "must be a mapping")
		} else {
			rtgUnknown(err, p+".set", sd, filterSetKeys)
			rtgInt(err, p+".set", sd, "preference", 0, 255)
			rtgInt(err, p+".set", sd, "ospf_metric", 0, 16777215)
			rtgInt(err, p+".set", sd, "local_pref", 0, 4294967295)
			rtgInt(err, p+".set", sd, "med", 0, 4294967295)
			if v, ok := sd.Get("next_hop"); ok {
				if s, isS := v.(string); !isS || (s != "vip" && !isIP4Text(s)) { // R-RTG-6
					err(p+".set.next_hop", "must be an IPv4 address or vip")
				}
			}
		}
	}
	if !inStrings(filterVerdicts, get(rd, "action")) {
		err(p+".action", "required: accept or reject")
	}
}

// checkOSPF validates routing.ospf: the areas and interfaces, the version and the filter references (R-RTG-1), and the HA refusal
// of R-RTG-3.
func checkOSPF(cfg, d dict, err rtgErr, filters map[string]dict) {
	v, ok := d.Get("ospf")
	if !ok {
		return
	}
	o, isD := v.(dict)
	if !isD {
		err("routing.ospf", "must be a mapping")
		return
	}
	rtgUnknown(err, "routing.ospf", o, ospfKeys)
	if e, ok := o.Get("enabled"); ok && !isBool(e) {
		err("routing.ospf.enabled", "must be true or false")
	}
	if !truthy(get(o, "enabled")) {
		return
	}
	if h, ok := get(cfg, "ha").(dict); ok && truthy(get(h, "enabled")) {
		err("routing.ospf", "is refused with ha.enabled: OSPF under HA is not rig-tested yet (Q-SCOPE-1)")
	}
	version := int64(2)
	if vv, ok := o.Get("version"); ok {
		if n, isInt := vv.(int64); !isInt || (n != 2 && n != 3) {
			err("routing.ospf.version", "must be 2 or 3")
		} else {
			version = n
		}
	}
	names := rtgIfaceNames(cfg)
	seen := map[string]string{}
	hasArea0 := false
	areas, isList := getd(o, "areas", []any{}).([]any)
	if !isList {
		err("routing.ospf.areas", "must be a list")
	}
	if len(areas) == 0 {
		err("routing.ospf.areas", "required when ospf is enabled: area 0 is needed")
	}
	for i, ae := range areas {
		p := fmt.Sprintf("routing.ospf.areas[%d]", i)
		ad, ok := ae.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		rtgUnknown(err, p, ad, ospfAreaKeys)
		id, idOK := rtgArea(get(ad, "id"))
		switch {
		case !has(ad, "id"):
			err(p+".id", "required: 0 or a dotted id")
		case !idOK:
			err(p+".id", "must be 0 or a dotted IPv4 id")
		case id == "0" || id == "0.0.0.0":
			hasArea0 = true
		}
		ifs, isL := getd(ad, "interfaces", []any{}).([]any)
		if !isL {
			err(p+".interfaces", "must be a list")
			continue
		}
		for j, ie := range ifs {
			checkOSPFIface(err, fmt.Sprintf("%s.interfaces[%d]", p, j), ie, version, names, seen, id)
		}
	}
	if len(areas) > 0 && !hasArea0 {
		err("routing.ospf.areas", "area 0 is required when ospf is enabled")
	}
	for _, key := range []string{"import", "export"} {
		fv, ok := o.Get(key)
		if !ok {
			continue
		}
		name, isStr := fv.(string)
		fd, known := filters[name]
		if !isStr || !known {
			err("routing.ospf."+key, "no filter named "+pystr(fv))
		} else {
			checkFilterFamily(err, "routing.ospf."+key, fd, version)
		}
	}
}

// checkFilterFamily refuses a filter rule whose prefix is of the other family than the OSPF version uses (R-RTG-1).
func checkFilterFamily(err rtgErr, p string, fd dict, version int64) {
	rules, _ := getd(fd, "rules", []any{}).([]any)
	for j, re := range rules {
		rd, _ := re.(dict)
		if !hasStr(get(rd, "match")) {
			continue
		}
		if net, msg := parseNetAny(pystrip(pystr(get(rd, "match"))), true); msg == "" && net.Addr().Is4() != (version == 2) {
			err(fmt.Sprintf("%s.rules[%d].match", p, j), fmt.Sprintf("is the wrong address family for OSPF version %d", version))
		}
	}
}

// checkOSPFIface validates one interface of an area: a known name, one area only, a type, the timers, the auth, and IPv6 for version 3.
func checkOSPFIface(err rtgErr, p string, ie any, version int64, names map[string]bool, seen map[string]string, area string) {
	d, ok := ie.(dict)
	if !ok {
		err(p, "must be a mapping")
		return
	}
	rtgUnknown(err, p, d, ospfIfaceKeys)
	name, isStr := get(d, "name").(string)
	if !isStr || name == "" {
		err(p+".name", "required: a WAN, LAN zone, link or ha0 of this node")
		return
	}
	if _, known := names[name]; !known {
		err(p+".name", "no interface named "+name+" (a WAN, LAN zone, link or ha0 of this node)")
		return
	}
	if prev, dup := seen[name]; dup {
		err(p+".name", "already in area "+prev+": an interface belongs to one area")
	}
	seen[name] = area
	if v, ok := d.Get("type"); ok && !inStrings(ospfTypes, v) {
		err(p+".type", "must be one of broadcast, ptp, nbma, ptmp, stub")
	}
	rtgInt(err, p, d, "cost", 1, 65535)
	rtgInt(err, p, d, "hello", 1, 65535)
	rtgInt(err, p, d, "dead", 1, 65535)
	if v, ok := d.Get("passive"); ok && !isBool(v) {
		err(p+".passive", "must be true or false")
	}
	if version == 3 && !names[name] {
		err(p+".name", name+" has no IPv6: version 3 needs IPv6 interfaces")
	}
	if av, ok := d.Get("auth"); ok {
		checkOSPFAuth(err, p+".auth", av, version)
	}
}

// checkOSPFAuth validates the md5 authentication of an interface: a key file, never an inline key, and a key id (R-RTG-1).
func checkOSPFAuth(err rtgErr, p string, av any, version int64) {
	ad, ok := av.(dict)
	if !ok {
		err(p, "must be a mapping")
		return
	}
	rtgUnknown(err, p, ad, ospfAuthKeys)
	if version == 3 {
		err(p, "OSPFv3 authenticates with IPsec, not md5: remove auth")
	}
	if !inStrings([]string{"md5"}, get(ad, "type")) {
		err(p+".type", "required: md5")
	}
	if _, has := ad.Get("key_id"); !has {
		err(p+".key_id", "required: 1 to 255")
	}
	rtgInt(err, p, ad, "key_id", 1, 255)
	kf, isStr := get(ad, "key_file").(string)
	switch {
	case !isStr || kf == "":
		err(p+".key_file", "required: an absolute path to a file that holds the key (never an inline key)")
	case !strings.HasPrefix(kf, "/"):
		err(p+".key_file", "must be an absolute path")
	default:
		if why := secretfiles.Confine(secretfiles.KeyOSPFAuth, kf); why != "" { // R-SEC-41
			err(p+".key_file", why)
		}
	}
}
