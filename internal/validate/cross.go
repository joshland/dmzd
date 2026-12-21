// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// pyIn is `needle in container` for a string needle: a list by equality, a string by substring, a mapping by key.
func pyIn(needle string, container any) bool {
	switch c := container.(type) {
	case []any:
		for _, e := range c {
			if isStr(e, needle) {
				return true
			}
		}
	case string:
		return strings.Contains(c, needle)
	case dict:
		_, ok := c.Get(needle)
		return ok
	}
	return false
}

func (r *run) checkCross() {
	cfg, ha := r.cfg, r.ha
	var names []string
	for _, n := range []string{r.wanName, r.lanName, r.haName} {
		if n != "" {
			names = append(names, n)
		}
	}
	hw, hwDict := get(ha, "wan").(dict)
	if r.haOn && hwDict && get(hw, "shared") == true {
		u := get(hw, "underlay_name")
		if !truthy(u) {
			wn := "None"
			if a := r.wanNameAny(); a != nil {
				wn = a.(string)
			}
			u = wn + "p"
		}
		names = append(names, pystr(u))
	}
	if hasDup(names) {
		r.err("interfaces", "wan/lan/ha names must be distinct")
	}

	var macs []string
	sharedMAC, haveShared := "", false
	if r.haOn && hwDict && truthy(get(hw, "mac")) {
		if res := normMAC(get(hw, "mac")); res.err == "" {
			sharedMAC, haveShared = res.v, true
		}
	}
	addMAC := func(m any) {
		if md, ok := m.(dict); ok && has(md, "mac") {
			if res := normMAC(get(md, "mac")); res.err == "" {
				macs = append(macs, res.v)
			}
		}
	}
	addMAC(get(r.wan, "match"))
	addMAC(get(r.lan, "match"))
	if r.haOn {
		if hi, ok := get(ha, "interface").(dict); ok {
			addMAC(get(hi, "match"))
		}
	}
	for _, l := range r.declared.list {
		if l.kind == "ethernet" {
			m := get(l.d, "match")
			if !truthy(m) {
				continue
			}
			addMAC(m)
			continue
		}
		for _, e := range l.members() {
			if ed, ok := e.(dict); ok {
				if m, ok := get(ed, "match").(dict); ok {
					addMAC(m)
				}
			}
		}
	}
	if hasDup(macs) {
		r.err("interfaces", "two interfaces share the same MAC")
	}
	if haveShared {
		for _, m := range macs {
			if m == sharedMAC {
				r.err("ha.wan.mac", sharedMAC+" is the MAC of one of this node's NICs; the shared MAC must be its own")
				break
			}
		}
	}
	for _, p := range []struct{ path, name string }{{"wan", r.wanName}, {"lan", r.lanName}, {"ha.interface", r.haName}} {
		if p.name == "" || !r.declared.has(p.name) {
			continue
		}
		viaed := false
		for _, v := range r.via {
			if v.path == p.path {
				viaed = true
			}
		}
		if !viaed {
			r.err(p.path+".name", fmt.Sprintf("'%s' is also declared in links; use 'link: %s' instead of 'match'", p.name, p.name))
		}
	}

	// IPv6: no overlapping prefixes; HA
	var v6 []claim
	wan6, _ := get(r.wan, "ipv6").(dict)
	if wan6 != nil && isStr(get(wan6, "mode"), "static") && truthy(get(wan6, "address")) {
		if res := parseIface6(get(wan6, "address")); res.err == "" {
			v6 = append(v6, claim{"wan.ipv6", res.v.net})
		}
	}
	if wan6 != nil && isStr(get(wan6, "mode"), "tunnel") {
		if t, ok := get(wan6, "tunnel").(dict); ok && truthy(get(t, "client_ipv6")) {
			if res := parseIface6(get(t, "client_ipv6")); res.err == "" {
				v6 = append(v6, claim{"wan.ipv6.tunnel", res.v.net})
			}
		}
	}
	if l6, ok := get(r.lan, "ipv6").(dict); ok && truthy(get(l6, "prefix")) {
		if res := parseNet6(get(l6, "prefix")); res.err == "" {
			v6 = append(v6, claim{"lan.ipv6", res.v})
		}
	}
	v6 = append(v6, r.extraLanV6...)
	for i, a := range v6 {
		for _, b := range v6[i+1:] {
			if a.net.Overlaps(b.net) {
				r.err("ipv6", fmt.Sprintf("%s %s overlaps %s %s", a.label, a.net, b.label, b.net))
			}
		}
	}
	// R-VAL-450: an IPv6 network behind a site peer overlaps no WAN, tunnel or LAN IPv6 network (peer against peer is the "subnets" check below)
	local6 := len(v6)
	for _, c := range r.claims {
		if !c.net.Addr().Is6() || !strings.HasPrefix(c.label, "vpn peer ") {
			continue
		}
		for _, b := range v6[:local6] {
			if c.net.Overlaps(b.net) {
				r.err("ipv6", fmt.Sprintf("%s %s overlaps %s %s", b.label, b.net, c.label, c.net))
			}
		}
	}
	if len(v6) > 0 && r.haOn {
		r.checkHAIPv6()
	}

	// a bond/bridge member carries no address and no VLAN
	members := map[string]string{}
	for _, l := range r.declared.list {
		if l.kind != "bond" && l.kind != "bridge" {
			continue
		}
		for _, e := range l.members() {
			if ref, ok := memberRef(e); ok && truthy(ref) {
				if s, isS := ref.(string); isS {
					members[s] = l.name
				}
			}
		}
	}
	for _, v := range r.via {
		if m, ok := members[v.ref]; ok {
			r.err(v.path+".link", fmt.Sprintf("'%s' is a member of '%s' and cannot carry an address; use '%s'", v.ref, m, m))
		}
	}
	for _, l := range r.declared.list {
		if l.kind != "vlan" {
			continue
		}
		if p, ok := get(l.d, "parent").(string); ok {
			if m, ok := members[p]; ok {
				r.err(l.path+".parent", fmt.Sprintf("'%s' is a member of '%s'; put the VLAN on '%s'", p, m, m))
			}
		}
	}
	all := append(append([]claim{}, r.nets...), r.claims...)
	for i, a := range all {
		for _, b := range all[i+1:] {
			if a.net.Overlaps(b.net) {
				r.err("subnets", fmt.Sprintf("%s %s overlaps %s %s", a.label, a.net, b.label, b.net))
			}
		}
	}
	_ = cfg
}

func hasDup(l []string) bool {
	seen := map[string]bool{}
	for _, s := range l {
		if seen[s] {
			return true
		}
		seen[s] = true
	}
	return false
}

// checkHAIPv6 is check_ha_ipv6 (R-VAL-328 to R-VAL-335).
func (r *run) checkHAIPv6() {
	ha := r.ha
	w6, _ := get(r.wan, "ipv6").(dict)
	vipD, vipIsDict := get(ha, "vip").(dict)
	var vipWanV, lan6V any
	if vipIsDict {
		vipWanV, lan6V = get(vipD, "wan"), get(vipD, "lan6")
	}
	if w6 != nil && w6.Len() > 0 {
		if !isStr(get(w6, "mode"), "tunnel") {
			// R-V6-9
			r.err("wan.ipv6", "with ha only mode 'tunnel' is supported (a static or SLAAC WAN address is per node; no shared v6 WAN address yet)")
		} else {
			t, _ := get(w6, "tunnel").(dict)
			if t == nil {
				t = emptyDict
			}
			if r.haShared && r.v2() {
				// a shared WAN has no WAN VIP: the tunnel ends on the DHCP address the active node holds (the guard moves it), and the broker is told when it changes
				if loc, ok := t.Get("local_ipv4"); ok && !isStr(loc, "auto") {
					r.err("wan.ipv6.tunnel.local_ipv4", "with ha.wan.shared the tunnel ends on the DHCP address: it must be 'auto' (or left out)")
				}
				if get(t, "update") == nil {
					r.err("wan.ipv6.tunnel.update", "required with ha.wan.shared: the DHCP address can change, and the broker has to be told where the tunnel ends")
				}
			} else if !truthy(vipWanV) {
				r.err("wan.ipv6.tunnel", "with ha the tunnel's local address is the shared WAN address, so ha.vip.wan is required")
			} else {
				ip := strings.SplitN(pystr(vipWanV), "/", 2)[0]
				if loc := getd(t, "local_ipv4", "auto"); !isStr(loc, "auto", ip) {
					r.err("wan.ipv6.tunnel.local_ipv4", "with ha it must be the shared WAN address "+ip+" (or auto)")
				}
			}
		}
	}
	l6, _ := get(r.lan, "ipv6").(dict)
	if l6 == nil || l6.Len() == 0 {
		return
	}
	if !truthy(get(l6, "address")) {
		r.err("lan.ipv6.address", "required with ha (this node's own address; the shared gateway is ha.vip.lan6)")
	}
	if !truthy(lan6V) {
		r.err("ha.vip.lan6", "required with ha when the LAN has ipv6 (the shared gateway address, e.g. the prefix's ::1/64)")
		return
	}
	vi := parseIface6(lan6V)
	if vi.err != "" {
		r.err("ha.vip.lan6", vi.err)
		return
	}
	var pre *netip.Prefix
	if truthy(get(l6, "prefix")) {
		p := parseNet6(get(l6, "prefix"))
		if p.err != "" {
			r.err("ha.vip.lan6", p.err)
			return
		}
		pre = &p.v
	}
	if pre != nil && vi.v.net != *pre {
		r.err("ha.vip.lan6", pystr(lan6V)+" must be inside "+pre.String())
	}
	if truthy(get(l6, "address")) {
		a := parseIface6(get(l6, "address"))
		if a.err != "" {
			r.err("ha.vip.lan6", a.err)
			return
		}
		if vi.v.ip == a.v.ip {
			r.err("ha.vip.lan6", "must differ from lan.ipv6.address")
		}
	}
}

// R-BGP-1: the bird: block is required exactly when something uses bird
func (r *run) checkBird() {
	bird := r.section("bird", get(r.cfg, "bird"))
	uses := isStr(r.wanMode, "bird") || isStr(get(r.lan, "mode"), "bird") || r.vpnBird
	if !uses {
		if truthy(get(r.cfg, "bird")) {
			r.err("bird", "block present but nothing (wan, lan, vpn peers) uses 'bird'")
		}
		return
	}
	if rid := get(bird, "router_id"); !truthy(rid) {
		r.err("bird.router_id", "required when wan, lan or a vpn peer uses 'bird'")
	} else {
		chk(r, "bird.router_id", parseIP4(rid))
	}
	la := get(bird, "local_asn")
	if r.vpnBird && !intIn(la, 1, 4294967295) {
		r.err("bird.local_asn", "required (integer) when a vpn peer uses 'bird'")
	} else if la != nil && !intIn(la, 1, 4294967295) {
		r.err("bird.local_asn", "must be an integer 1-4294967295")
	}
	if cf := get(bird, "config_file"); !truthy(cf) {
		r.err("bird.config_file", "required when wan, lan or a vpn peer uses 'bird'")
	} else if !isAbs(cf) {
		r.err("bird.config_file", "must be an absolute path")
	} else if s, _ := cf.(string); !plainPath(s) { // R-SEC-57
		r.err("bird.config_file", "must be a cleaned path of plain file names (letters, digits and ._@+-)")
	}
}

func (r *run) knownZones() []string {
	if r.zonesSet {
		return r.zones
	}
	return zoneNames(r.cfg)
}

func inPrefix(a netip.Addr, prefix any) bool {
	res := parseNet6(pystr(prefix))
	if res.err != "" {
		// _in_prefix accepts any network family; a v4 network never holds a v6 address
		return false
	}
	return inNet(res.v, a)
}

func (r *run) checkFirewall() {
	cfg := r.cfg
	fw := r.section("firewall", get(cfg, "firewall"))
	if !isStr(getd(fw, "lan_to_wan", "allow"), "allow", "deny") {
		r.err("firewall.lan_to_wan", "must be 'allow' or 'deny'")
	}
	if !isStr(getd(fw, "between_zones", "deny"), "allow", "deny") {
		r.err("firewall.between_zones", "must be 'allow' or 'deny' (what happens between LAN zones that firewall.zones does not mention)")
	}
	if !isStr(getd(fw, "hold_ssh", "lan"), "all", "lan", "none") {
		r.err("firewall.hold_ssh", "must be one of all, lan, none (who may reach ssh while the hold ruleset is the only one loaded)")
	}
	if has(fw, "hold_strict") {
		switch {
		case !isBool(get(fw, "hold_strict")):
			r.err("firewall.hold_strict", "must be true or false")
		case truthy(get(fw, "hold_strict")) && !isStr(getd(fw, "hold_ssh", "lan"), "lan"):
			r.err("firewall.hold_strict", "needs hold_ssh: lan (it narrows the LAN rule; with all or none there is nothing to narrow)")
		case truthy(get(fw, "hold_strict")) && !schemaV2(r.cfg):
			r.err("firewall.hold_strict", "needs schema_version: 2 (R-FW-42)")
		}
	}
	for _, s := range []struct {
		key     string
		allowed []string
		text    string
	}{{"wan_to_local", []string{"icmp", "ssh"}, "icmp, ssh"}, {"lan_to_local", lanServices, "api, dhcp, dns, icmp, ssh"}} {
		if !has(fw, s.key) {
			continue
		}
		l, ok := get(fw, s.key).([]any)
		if !ok {
			r.err("firewall."+s.key, "must be a list")
			continue
		}
		for _, sv := range l {
			if !isStr(sv, s.allowed...) {
				r.err("firewall."+s.key, "unknown service '"+pystr(sv)+"' (allowed: "+s.text+")")
			}
		}
		r.noTwice("firewall."+s.key, l, s.allowed)
	}
	r.checkLocalPorts(fw)
	r.checkPublish(fw)
	if zv := get(fw, "zones"); zv != nil {
		known := r.knownZones()
		zl, ok := zv.([]any)
		if !ok {
			r.err("firewall.zones", "must be a list of {from, to, action}")
		}
		for i, z := range zl {
			zp := fmt.Sprintf("firewall.zones[%d]", i)
			zd, ok := z.(dict)
			if !ok {
				r.err(zp, "must be a mapping")
				continue
			}
			r.unknown(zp, zd, []string{"from", "to", "action"})
			for _, k := range []string{"from", "to"} {
				if !isStr(get(zd, k), known...) {
					r.err(zp+"."+k, "'"+pystr(get(zd, k))+"' is not a LAN zone (zones: "+strings.Join(known, ", ")+")")
				}
			}
			if pyEq(get(zd, "from"), get(zd, "to")) {
				r.err(zp, "from and to are the same zone")
			}
			if !isStr(get(zd, "action"), "allow", "deny") {
				r.err(zp+".action", "must be 'allow' or 'deny'")
			}
		}
	}
	if iv := get(fw, "inbound"); iv != nil {
		il, ok := iv.([]any)
		if !ok {
			r.err("firewall.inbound", "must be a list of {to, proto, ports, from}")
		}
		var lans []any
		if l, ok := get(cfg, "lan").([]any); ok {
			lans = l
		} else {
			lans = []any{get(cfg, "lan")}
		}
		for i, xv := range il {
			ip := fmt.Sprintf("firewall.inbound[%d]", i)
			x, ok := xv.(dict)
			if !ok {
				r.err(ip, "must be a mapping")
				continue
			}
			r.unknown(ip, x, []string{"to", "proto", "ports", "from"})
			var to netip.Addr
			toOK := false
			if truthy(get(x, "to")) {
				to, toOK = chk(r, ip+".to", parseIP6(get(x, "to")))
			} else {
				r.err(ip+".to", "required (an IPv6 address)")
			}
			if !isStr(get(x, "proto"), "tcp", "udp", "icmp") {
				r.err(ip+".proto", "must be tcp, udp or icmp")
			}
			if isStr(get(x, "proto"), "tcp", "udp") {
				if e := parsePorts(get(x, "ports")); e != "" {
					r.err(ip+".ports", e)
				}
			} else if has(x, "ports") {
				r.err(ip+".ports", "only with tcp or udp")
			}
			if !isStr(getd(x, "from", "wan"), "wan", "any") {
				r.err(ip+".from", "must be 'wan' or 'any' (a LAN or VPN source needs no pinhole)")
			}
			if toOK {
				found := false
				for _, e := range lans {
					if ed, ok := e.(dict); ok {
						if l6, ok := get(ed, "ipv6").(dict); ok && truthy(get(l6, "prefix")) && inPrefix(to, get(l6, "prefix")) {
							found = true
						}
					}
				}
				// R-VAL-367, Q-VAL-3/Q-VAL-10: the other zones' prefixes count too (zone 0's run holds them as extraLanV6).
				for _, c := range r.extraLanV6 {
					if inNet(c.net, to) {
						found = true
					}
				}
				for _, n := range routeNets(r.cfg) { // R-RT-3: a network routed behind a LAN
					if n.Addr().Is6() && n.Contains(to) {
						found = true
					}
				}
				if !found {
					r.err(ip+".to", to.String()+" is not inside any LAN's ipv6.prefix")
				}
			}
		}
	}
	lanToLocal := svcList(get(fw, "lan_to_local"), []any{"ssh"})
	if !pyIn("ssh", lanToLocal) && !truthy(get(fw, "allow_lockout")) {
		r.err("firewall.lan_to_local", "no 'ssh'; this could lock you out (set firewall.allow_lockout: true to accept)")
	}

	seenFwd := map[string]bool{}
	type fwdPort struct {
		proto, wip, from string
		lo, hi           int64
	}
	var fwdPorts []fwdPort
	for i, fv := range r.each("firewall.port_forwards", get(fw, "port_forwards")) {
		p := fmt.Sprintf("firewall.port_forwards[%d]", i)
		f, ok := fv.(dict)
		if !ok {
			r.err(p, "must be a mapping")
			continue
		}
		// R-CFG-22: list items have closed key sets
		r.unknown(p, f, []string{"proto", "port", "to", "to_port", "wan_ip", "from"})
		r.v2Keys(p, f, "from")
		_, fromKey := r.natFrom(p, f) // R-NAT-1
		if !isStr(get(f, "proto"), "tcp", "udp") {
			r.err(p+".proto", "must be 'tcp' or 'udp'")
		}
		pLo, pHi, rangeOK := ForwardPorts(get(f, "port"))
		isRange := pHi != 0
		switch {
		case !rangeOK: // the formula's messages, word for word
			r.err(p+".port", "must be an integer 1-65535")
			if !intIn(getd(f, "to_port", get(f, "port")), 1, 65535) {
				r.err(p+".to_port", "must be an integer 1-65535")
			}
		case isRange:
			if _, has := f.Get("to_port"); has {
				r.err(p+".to_port", "a port range is forwarded to the same ports: leave to_port out")
			}
		default:
			if !intIn(getd(f, "to_port", get(f, "port")), 1, 65535) {
				r.err(p+".to_port", "must be an integer 1-65535")
			}
		}
		to, toOK := chk(r, p+".to", parseIP4(getd(f, "to", "")))
		if toOK && r.lanAddr != nil {
			in := false
			for _, n := range append(append([]netip.Prefix{}, r.lanNets...), behindNets(r.cfg)...) { // R-RT-3, R-NAT-7: a route's destination, a remote network or a relay subnet too
				if inNet(n, to) {
					in = true
				}
			}
			if !in {
				r.err(p+".to", fmt.Sprintf("%s is outside the LAN %s", to, r.lanAddr.net))
			}
		}
		var wip netip.Addr
		wipOK := false
		if get(f, "wan_ip") != nil {
			if w, ok := chk(r, p+".wan_ip", parseIP4(get(f, "wan_ip"))); ok {
				wip, wipOK = w, true
				r.checkWANIP(p+".wan_ip", w)
			}
		}
		if isStr(get(f, "proto"), "tcp") && rangeOK && pLo <= 22 && 22 <= max(pLo, pHi) && !wipOK {
			wl := svcList(get(fw, "wan_to_local"), []any{"icmp"})
			if pyIn("ssh", wl) && !truthy(get(fw, "allow_lockout")) {
				r.err(p, "forwarding tcp/22 on every WAN address would hijack SSH to this firewall (wan_to_local has 'ssh'); set wan_ip to a spare WAN address or firewall.allow_lockout: true")
			}
		}
		wipS := ""
		if wipOK {
			wipS = wip.String()
		}
		key := pyrepr(get(f, "proto")) + "|" + pyrepr(get(f, "port")) + "|" + wipS + "|" + fromKey
		if rangeOK { // a range collides with any forward of the same protocol, source and address whose ports overlap it
			for _, o := range fwdPorts {
				if o.proto == pystr(get(f, "proto")) && o.wip == wipS && o.from == fromKey && o.lo <= max(pLo, pHi) && pLo <= max(o.lo, o.hi) && (isRange || o.hi != 0) {
					r.err(p, fmt.Sprintf("the ports of this forward overlap an earlier forward (%d-%d)", o.lo, max(o.lo, o.hi)))
				}
			}
			fwdPorts = append(fwdPorts, fwdPort{pystr(get(f, "proto")), wipS, fromKey, pLo, pHi})
		}
		if seenFwd[key] {
			msg := fmt.Sprintf("duplicate forward for %s/%s", pystr(get(f, "proto")), pystr(get(f, "port")))
			if wipOK {
				msg += " on " + wipS
			}
			r.err(p, msg)
		}
		seenFwd[key] = true
	}

	r.checkNatTable(fw) // R-NAT-11

	snat := get(fw, "snat")
	var snatL []any
	if snat != nil {
		l, ok := snat.([]any)
		if !ok {
			r.err("firewall.snat", "must be a list")
		}
		snatL = l
	}
	var seenSrc []string
	for i, ev := range snatL {
		p := fmt.Sprintf("firewall.snat[%d]", i)
		e, ok := ev.(dict)
		if !ok {
			r.err(p, "must be a mapping")
			continue
		}
		r.unknown(p, e, []string{"from", "wan_ip", "to", "static_ports", "ports"})
		r.v2Keys(p, e, "to", "static_ports", "ports")
		srcs, srcErr := ParseNet4Range(getd(e, "from", ""), true) // a range is its CIDRs, each pinned like a network
		if srcErr != "" {
			r.err(p+".from", srcErr)
		}
		toP := r.natTo(p, e)    // R-NAT-2
		r.natStatic(p, e, srcs) // R-NAT-3
		for _, src := range srcs {
			if r.lanAddr != nil {
				in := false
				for _, n := range append(append([]netip.Prefix{}, r.lanNets...), behindNets(r.cfg)...) { // R-NAT-7: SNAT for any address or subnet behind the zone's routers too (Q-FW-13)
					if subnetOf(src, n) {
						in = true
					}
				}
				if !in {
					s := make([]string, len(r.lanNets))
					for j, n := range r.lanNets {
						s[j] = n.String()
					}
					sort.Strings(s)
					r.err(p+".from", fmt.Sprintf("%s is not inside a LAN network (%s)", src, strings.Join(s, ", ")))
				}
			}
			key := src.String() + "|"
			if toP != nil {
				key += toP.String()
			}
			if ps := get(e, "ports"); ps != nil { // report-166: a host's static ports for some ports, then its other traffic, is two matches, not one pinned twice
				key += "|" + fmt.Sprint(ps)
			}
			if slices.Contains(seenSrc, key) {
				r.err(p+".from", src.String()+" is already pinned")
			}
			seenSrc = append(seenSrc, key)
		}
		if w, ok := chk(r, p+".wan_ip", parseIP4(getd(e, "wan_ip", ""))); ok {
			r.checkWANIP(p+".wan_ip", w)
		}
	}
}

// checkWANIP is the shared-or-configured WAN address test of R-VAL-320, R-VAL-321, R-VAL-376, R-VAL-377, R-VAL-387, R-VAL-388.
func (r *run) checkWANIP(path string, ip netip.Addr) {
	allowed, kind := r.wanIPs, "a configured WAN address"
	if r.haOn && len(r.sharedWanIPs) > 0 {
		allowed, kind = r.sharedWanIPs, "a shared (ha.vip) WAN address"
	}
	if !allowed[ip] {
		r.err(path, fmt.Sprintf("%s is not %s%s", ip, kind, haveList(allowed)))
	}
}

// svcList is _svc_list: a service list as the lockout checks read it; a missing, empty or malformed value (reported elsewhere) is the default.
func svcList(v any, def []any) any {
	switch x := v.(type) {
	case []any:
		if len(x) > 0 {
			return x
		}
	case string:
		if x != "" {
			return x
		}
	}
	return def
}

// schemaV2 is whether the document says schema_version: 2.
func schemaV2(cfg dict) bool { n, _ := get(cfg, "schema_version").(int64); return n == 2 }

// noTwice refuses a known service listed twice in one list (R-VAL-455, Q-VAL-8): the ruleset would carry the rule twice. An unknown one is already
// refused as unknown.
func (r *run) noTwice(path string, l []any, allowed []string) {
	seen := map[string]bool{}
	for _, sv := range l {
		if !isStr(sv, allowed...) {
			continue
		}
		k := pystr(sv)
		if seen[k] {
			r.err(path, "'"+k+"' is listed twice")
		}
		seen[k] = true
	}
}
