// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"net/netip"
	"strconv"
)

func (r *run) v2() bool { return isV2(r.cfg) }

// checkHASchema is R-HA-32 (Q-HA-23): HA is a schema 2 feature. It speaks only when nothing else is wrong (Validate calls it last), so a schema 1 HA document that
// is also broken keeps the error list it always had (reference/golden_errors) and a valid one is told to move. No exception: a bird WAN is accepted
// in schema 2 since Q-HA-24 (R-HA-22), so the bird reference moved too.
func (r *run) checkHASchema() []string {
	if r.haOn && !r.v2() {
		return []string{"ha.enabled: a schema 1 document cannot enable HA: move it to schema_version: 2 (Q-HA-23)"}
	}
	return nil
}

func (r *run) checkHA() {
	cfg, ha := r.cfg, r.ha
	r.haOn = truthy(get(cfg, "ha")) && truthy(get(ha, "enabled"))
	if !r.haOn {
		if truthy(get(cfg, "ha")) && get(ha, "enabled") == nil {
			r.err("ha.enabled", "must be true or false (or remove the ha block)")
		}
		return
	}
	vip := r.section("ha.vip", get(ha, "vip"))
	haIf := r.section("ha.interface", get(ha, "interface"))
	if !isStr(get(ha, "role"), "primary", "secondary") {
		r.err("ha.role", "must be 'primary' or 'secondary'")
	}
	if !truthy(get(ha, "interface")) {
		r.err("ha.interface", "required")
	} else {
		r.haName = r.ifaceRef("ha.interface", haIf, "ha0")
		if truthy(get(haIf, "address")) {
			r.haAddr = chkIface(r, "ha.interface.address", parseIface4(get(haIf, "address")))
		} else {
			r.err("ha.interface.address", "required")
		}
		if r.haAddr != nil {
			r.addNet("ha", r.haAddr.net)
			if r.haAddr.net.Bits() > 30 {
				r.err("ha.interface.address", "prefix must be /30 or larger")
			}
		}
	}
	var peer netip.Addr
	peerOK := false
	if truthy(get(ha, "peer")) {
		peer, peerOK = chk(r, "ha.peer", parseIP4(get(ha, "peer")))
	} else {
		r.err("ha.peer", "required")
	}
	if peerOK && r.haAddr != nil {
		if !inNet(r.haAddr.net, peer) {
			r.err("ha.peer", peer.String()+" is outside "+r.haAddr.net.String())
		}
		if peer == r.haAddr.ip {
			r.err("ha.peer", "same as this node's HA address")
		}
	}
	if !intIn(getd(ha, "vrid", int64(10)), 1, 255) {
		r.err("ha.vrid", "must be an integer 1-255")
	}
	if apf := get(ha, "auth_pass_file"); !truthy(apf) {
		r.err("ha.auth_pass_file", "required")
	} else if nonstr(apf) {
		r.err("ha.auth_pass_file", mustBeString)
	} else if why := secretfiles.Confine(secretfiles.KeyHAAuth, apf.(string)); why != "" { // R-SEC-41
		r.err("ha.auth_pass_file", why)
	}
	if !isBool(getd(ha, "preempt", true)) {
		r.err("ha.preempt", "must be true or false")
	}
	if !truthy(get(vip, "lan")) {
		r.err("ha.vip.lan", "required")
	} else {
		r.vipLan = chkIface(r, "ha.vip.lan", parseIface4(get(vip, "lan")))
		if r.vipLan != nil && r.lanAddr != nil {
			if r.vipLan.net != r.lanAddr.net {
				r.err("ha.vip.lan", fmt.Sprintf("%s must be in %s with the same prefix", r.vipLan, r.lanAddr.net))
			}
			if r.vipLan.ip == r.lanAddr.ip {
				r.err("ha.vip.lan", "must differ from lan.address")
			}
		}
	}
	r.haShared = r.checkHAShared(vip)
	switch {
	case isStr(r.wanMode, "bird"):
		if truthy(get(vip, "wan")) {
			r.err("ha.vip.wan", "not used when wan.mode is 'bird'")
		}
		// R-HA-22, Q-HA-24: HA with a bird WAN is accepted in schema 2; it is rendered and unit-tested only, never rig-tested, and bird stays unvetted.
	case r.haShared:
	default:
		if r.wanDHCP {
			r.err("wan.address", "HA needs a static WAN address (or wan.mode 'bird'; or ha.wan.shared: true for one shared DHCP address, SPEC 9.9)")
		}
		if !truthy(get(vip, "wan")) {
			if !isStr(get(ha, "mode"), SplitMode) { // R-SPLIT-6: a WAN VIP per slice is optional, the slice's clients are then masqueraded to the node's own address
				r.err("ha.vip.wan", "required for HA with a gateway-mode WAN")
			}
		} else {
			r.vipWan = chkIface(r, "ha.vip.wan", parseIface4(get(vip, "wan")))
			if r.vipWan != nil && r.wanAddr != nil {
				if r.vipWan.net != r.wanAddr.net {
					r.err("ha.vip.wan", fmt.Sprintf("%s must be in %s with the same prefix", r.vipWan, r.wanAddr.net))
				}
				if r.vipWan.ip == r.wanAddr.ip {
					r.err("ha.vip.wan", "must differ from wan.address")
				}
				if gw := get(r.wan, "gateway"); truthy(gw) && r.vipWan.ip.String() == pystr(gw) {
					r.err("ha.vip.wan", "same as wan.gateway")
				}
			}
		}
	}
}

// wanNameAny is wan_name: None when there is no wan.
func (r *run) wanNameAny() any {
	if !truthy(get(r.cfg, "wan")) {
		return nil
	}
	return r.wanName
}

// checkHAShared is check_ha_shared (3.8). It returns whether the shared WAN is on.
func (r *run) checkHAShared(vip dict) bool {
	ha := r.ha
	hwV := get(ha, "wan")
	hw, hwIsDict := hwV.(dict)
	shared := false
	if hwIsDict {
		shared = get(hw, "shared") == true
	}
	if hwV != nil {
		r.section("ha.wan", hwV)
		if !hwIsDict {
			return false
		}
		if has(hw, "shared") && !isBool(get(hw, "shared")) {
			r.err("ha.wan.shared", "must be true or false")
		}
		if !shared {
			for _, k := range hw.Keys() {
				if ks, _ := k.(string); ks != "shared" || !isStrKey(k) {
					r.err("ha.wan."+pystr(k), "only with ha.wan.shared: true")
				}
			}
		}
	}
	if !shared {
		for _, k := range []string{"peer_lan", "witness", "takeback", "sync_port", "sync_key_file"} {
			if k == "peer_lan" && r.v2() { // R-DNSN-6: the peer's real LAN address, for dns.advertise_peer; checked in checkAdvertisePeer
				continue
			}
			if r.v2() && (k == "sync_port" || k == "sync_key_file") { // Q-HA-18: the guard runs in every pair, so a VIP pair has a sync key too (schema 2)
				continue
			}
			if has(ha, k) {
				r.err("ha."+k, "only with ha.wan.shared: true")
			}
		}
		if r.v2() { // Q-HA-27 (option B): every schema 2 HA pair names the key; no default path, no silent unpaired pair (R-VAL-441)
			r.checkSyncKey()
		}
		if r.v2() && has(ha, "sync_port") {
			r.checkSyncPort()
		}
		return false
	}
	if !isStr(r.wanMode, "gateway") {
		r.err("ha.wan.shared", "needs wan.mode 'gateway'")
	}
	if !r.wanDHCP {
		r.err("ha.wan.shared", "needs wan.address: dhcp (the DHCP address is the shared address)")
	}
	if truthy(get(vip, "wan")) {
		r.err("ha.vip.wan", "not allowed with ha.wan.shared (the DHCP address is the shared WAN address)")
	}
	if has(r.wan, "link") {
		r.err("wan.link", "not allowed with ha.wan.shared (the WAN is matched by wan.match; the physical NIC becomes the underlay)")
	}
	if truthy(get(r.wan, "secondary")) {
		r.err("wan.secondary", "not allowed with ha.wan.shared")
	}
	if get(r.wan, "ipv6") != nil && !r.v2() { // schema v2: a 6in4 tunnel on the shared WAN (checkHAIPv6); v1 keeps the formula's refusal
		r.err("wan.ipv6", "not allowed with ha.wan.shared yet (no IPv6 on the shared WAN, SPEC 9.9 non-goals)")
	}
	if truthy(get(vip, "secondary")) {
		items, _ := iterate(get(vip, "secondary")) // a non-list is reported by checkSecondaries
		for i, v := range items {
			if res := parseIface4(v); res.err == "" && r.lanAddr != nil && res.v.net != r.lanAddr.net {
				r.err(fmt.Sprintf("ha.vip.secondary[%d]", i), pystr(v)+" is not on the LAN; WAN-side shared addresses are not allowed with ha.wan.shared")
			}
		}
	}

	var underRaw any = get(hw, "underlay_name")
	if !truthy(underRaw) {
		wn := "None"
		if a := r.wanNameAny(); a != nil {
			wn = a.(string)
		}
		underRaw = wn + "p"
	}
	under := pystr(underRaw)
	r.underRaw = underRaw
	if !matchStr(reIfname, underRaw) {
		r.err("ha.wan.underlay_name", "invalid interface name '"+under+"' (at most 15 characters; the default is wan.name plus 'p')")
	} else if pyEq(underRaw, r.wanNameAny()) {
		r.err("ha.wan.underlay_name", "must differ from wan.name")
	}
	var ua *iface
	if get(hw, "underlay_address") != nil {
		ua = chkIface(r, "ha.wan.underlay_address", parseIface4(get(hw, "underlay_address")))
		if ua != nil {
			r.addNet("underlay", ua.net)
		}
	}
	if get(hw, "underlay_gateway") != nil {
		if get(hw, "underlay_address") == nil {
			r.err("ha.wan.underlay_gateway", "needs ha.wan.underlay_address")
		} else if ug, ok := chk(r, "ha.wan.underlay_gateway", parseIP4(get(hw, "underlay_gateway"))); ok && ua != nil {
			if !inNet(ua.net, ug) {
				r.err("ha.wan.underlay_gateway", ug.String()+" is outside "+ua.net.String())
			} else if ug == ua.ip {
				r.err("ha.wan.underlay_gateway", "same as ha.wan.underlay_address")
			}
		}
	}
	if routes := get(hw, "underlay_routes"); routes != nil {
		if get(hw, "underlay_gateway") == nil {
			r.err("ha.wan.underlay_routes", "needs ha.wan.underlay_gateway")
		} else if l, ok := routes.([]any); !ok || len(l) == 0 {
			r.err("ha.wan.underlay_routes", "must be a non-empty list of CIDRs")
		} else {
			for i, rt := range l {
				p := fmt.Sprintf("ha.wan.underlay_routes[%d]", i)
				if n, ok := chk(r, p, parseNet4(rt)); ok && n.Bits() == 0 {
					r.err(p, "not the default route (the shared WAN carries it)")
				}
			}
		}
	}
	if get(hw, "mac") != nil {
		if mac, ok := chk(r, "ha.wan.mac", normMAC(get(hw, "mac"))); ok {
			if b, _ := strconv.ParseUint(mac[:2], 16, 8); b&1 != 0 {
				r.err("ha.wan.mac", mac+" is a multicast address; it must be a unicast MAC")
			}
			if mac == "00:00:00:00:00:00" {
				r.err("ha.wan.mac", "all zeros")
			}
		}
	}
	r.checkSyncKey()
	var pl netip.Addr
	plOK := false
	if !truthy(get(ha, "peer_lan")) {
		r.err("ha.peer_lan", "required with ha.wan.shared (the peer's own LAN address, the second heartbeat path)")
	} else {
		pl, plOK = chk(r, "ha.peer_lan", parseIP4(get(ha, "peer_lan")))
	}
	if plOK && r.lanAddr != nil {
		if !inNet(r.lanAddr.net, pl) {
			r.err("ha.peer_lan", pl.String()+" is outside the LAN "+r.lanAddr.net.String())
		}
		if pl == r.lanAddr.ip {
			r.err("ha.peer_lan", "same as this node's lan.address (it is the peer's address)")
		}
		if r.vipLan != nil && pl == r.vipLan.ip {
			r.err("ha.peer_lan", "same as ha.vip.lan (it is the peer's own address, not the shared one)")
		}
	}
	if get(ha, "witness") != nil {
		if wi, ok := chk(r, "ha.witness", parseIP4(get(ha, "witness"))); ok && r.lanAddr != nil {
			if !inNet(r.lanAddr.net, wi) {
				r.err("ha.witness", wi.String()+" is outside the LAN "+r.lanAddr.net.String())
			}
			if wi == r.lanAddr.ip || (plOK && wi == pl) || (r.vipLan != nil && wi == r.vipLan.ip) {
				r.err("ha.witness", "must be a third host, not this node, the peer or the VIP")
			}
		}
	}
	tb := r.section("ha.takeback", get(ha, "takeback"))
	mode := getd(tb, "mode", "delay")
	if !isStr(mode, "delay", "manual", "window") {
		r.err("ha.takeback.mode", "must be one of delay, manual, window")
	}
	for _, x := range []struct {
		k       string
		lo, def int64
	}{{"delay", 30, 300}, {"max", 1, 3}, {"period", 60, 3600}} {
		if !intAtLeast(getd(tb, x.k, x.def), x.lo) {
			r.err("ha.takeback."+x.k, fmt.Sprintf("integer, at least %d", x.lo))
		}
	}
	if isStr(mode, "window") || has(tb, "window") {
		w := get(tb, "window")
		if w == nil {
			r.err("ha.takeback.window", "required with mode 'window' (HH:MM-HH:MM, local time, may wrap midnight)")
		} else if mt := windowMatch(w); mt == nil {
			r.err("ha.takeback.window", "'"+pystr(w)+"' is not HH:MM-HH:MM")
		} else if mt[1] == mt[3] && mt[2] == mt[4] {
			r.err("ha.takeback.window", "start and end are the same")
		}
		if !isStr(mode, "window") && has(tb, "window") {
			r.err("ha.takeback.window", "only with mode 'window'")
		}
	}
	r.checkSyncPort()

	wm, _ := get(r.wan, "match").(dict)
	if wm == nil {
		wm = emptyDict
	}
	wmac, wmacOK := "", false
	if has(wm, "mac") {
		if res := normMAC(get(wm, "mac")); res.err == "" {
			wmac, wmacOK = res.v, true
		}
	}
	isWanNIC := func(ref any) bool { return pyEq(ref, r.wanNameAny()) || pyEq(ref, underRaw) }
	for _, l := range r.declared.list {
		if l.kind == "vlan" && isWanNIC(get(l.d, "parent")) {
			r.err(l.path+".parent", "'"+pystr(get(l.d, "parent"))+"' is the shared WAN's NIC; a link cannot sit on it with ha.wan.shared")
		}
		if l.kind != "bond" && l.kind != "bridge" {
			continue
		}
		for i, e := range l.members() {
			ref, _ := memberRef(e)
			em := emptyDict
			if ed, ok := e.(dict); ok {
				if m, ok := get(ed, "match").(dict); ok {
					em = m
				}
			}
			emac, emacOK := "", false
			if has(em, "mac") {
				if res := normMAC(get(em, "mac")); res.err == "" {
					emac, emacOK = res.v, true
				}
			}
			if isWanNIC(ref) || (wmacOK && emacOK && emac == wmac) || (truthy(get(wm, "name")) && pyEq(get(em, "name"), get(wm, "name"))) {
				r.err(fmt.Sprintf("%s.members[%d]", l.path, i), "is the shared WAN's NIC; a "+l.kind+" cannot take it with ha.wan.shared")
			}
		}
	}
	return true
}

func isStrKey(k any) bool { _, ok := k.(string); return ok }

// checkSyncKey is ha.sync_key_file: the HMAC key of the guard's sync channel (R-SEC-41), in every HA pair (Q-HA-18, A-2).
func (r *run) checkSyncKey() {
	ha := r.ha
	kf := get(ha, "sync_key_file")
	if s, isS := kf.(string); !truthy(kf) && haIsShared(ha) {
		r.err("ha.sync_key_file", "required with ha.wan.shared (HMAC key of the guard's sync channel, at least 32 bytes, mode 0600; not the VRRP secret)")
	} else if !truthy(kf) {
		r.err("ha.sync_key_file", "required in every schema 2 HA pair (Q-HA-27; HMAC key of the guard's sync channel and of the pairing hello, an absolute path such as /etc/dmz/ha/sync.key, at least 32 bytes, mode 0600, the same on both nodes; not the VRRP secret)")
	} else if !isS || len(s) == 0 || s[0] != '/' {
		r.err("ha.sync_key_file", "must be an absolute path")
	} else if pyEq(kf, get(ha, "auth_pass_file")) {
		r.err("ha.sync_key_file", "must be a different file than ha.auth_pass_file (the VRRP password is at most 8 characters)")
	} else if why := secretfiles.Confine(secretfiles.KeyHASync, s); why != "" { // R-SEC-41
		r.err("ha.sync_key_file", why)
	}
}

// checkSyncPort is ha.sync_port (the guard's sync channel).
func (r *run) checkSyncPort() {
	ha := r.ha
	port := getd(ha, "sync_port", int64(7307))
	if !intIn(port, 1024, 65535) {
		r.err("ha.sync_port", "integer 1024-65535")
	} else if n, _ := asBig(port); n.Int64() == 3780 || n.Int64() == 8000 || n.Int64() == 22 || n.Int64() == 53 || n.Int64() == 67 {
		r.err("ha.sync_port", n.String()+" is used by another service")
	}
}

// haIsShared is ha.wan.shared: true, the case whose missing-key message is the older one (reference/golden_errors/sw-underlay3).
func haIsShared(ha dict) bool {
	hw, _ := get(ha, "wan").(dict)
	return hw != nil && get(hw, "shared") == true
}
