// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"regexp"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// ha.mode and ha.slices (R-SPLIT-1 to R-SPLIT-4, Q-HA-48): split-ha, a live VIP slice on each node. The slices are validated here, once, and desugared into the
// ha.vip form every other check and renderer already knows (the first slice's VIPs are ha.vip.lan and ha.vip.wan, every other VIP is a secondary or a zone VIP), so the
// address rules (a VIP in its zone's network, not the node's own address, not twice) hold for every slice's VIP without a second copy of them.

// SplitMode is ha.mode's value for split-ha; the default is "active-standby".
const SplitMode = "split"

// MaxSlices bounds ha.slices: each slice is one VRRP instance with its own VRID (ha.vrid + index, at most 255).
const MaxSlices = 8

var reSliceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,14}$`)

type splitZone struct {
	name   string
	net    netip.Prefix
	addrs  []netip.Addr
	dhcpOn bool
	rng    *ipRange
	rsv    map[netip.Addr]bool // reservation addresses
}

func splitZones(cfg dict) []splitZone {
	var out []splitZone
	for _, z := range relayZones(cfg) {
		rz := zoneOfDict(z.d)
		sz := splitZone{name: rz.name, addrs: rz.addrs, rsv: map[netip.Addr]bool{}}
		if res := parseIface4(get(z.d, "address")); res.err == "" {
			sz.net = res.v.net
		}
		dh, _ := get(z.d, "dhcp").(dict)
		if dh == nil {
			dh = emptyDict
		}
		sz.dhcpOn = getd(dh, "enabled", true) == true
		if res := parseRange(get(dh, "range")); res.err == "" {
			r := res.v
			sz.rng = &r
		}
		for _, e := range listOf(get(dh, "reservations")) {
			if d, ok := e.(dict); ok {
				if res := parseIP4(get(d, "ip")); res.err == "" {
					sz.rsv[res.v] = true
				}
			}
		}
		out = append(out, sz)
	}
	return out
}

func zoneByName(zones []splitZone, name string) *splitZone {
	for i := range zones {
		if zones[i].name == name {
			return &zones[i]
		}
	}
	return nil
}

type splitSlice struct {
	name, owner string
	lan         map[string]iface // zone -> VIP
	wan         *iface
	ranges      map[string]ipRange
	rsvs        []netip.Addr
}

// ExpandSplit validates ha.mode and ha.slices and returns the document with ha.vip filled from the slices (R-SPLIT-1, R-SPLIT-2). A document that is not in split mode
// is returned as given (a document with ha.slices but without the mode is refused). It never changes doc.
func ExpandSplit(doc any) (any, []string) {
	cfg, ok := doc.(dict)
	if !ok {
		return doc, nil
	}
	ha, _ := get(cfg, "ha").(dict)
	if ha == nil || !truthy(get(ha, "enabled")) {
		return doc, nil
	}
	if has(ha, "mode") && !isStr(get(ha, "mode"), "active-standby", SplitMode) {
		return doc, []string{"ha.mode: must be 'active-standby' or 'split' (Q-HA-48)"}
	}
	if !isStr(get(ha, "mode"), SplitMode) {
		if has(ha, "slices") {
			return doc, []string{"ha.slices: only with ha.mode: split (Q-HA-48)"}
		}
		return doc, nil
	}
	var errs []string
	bad := func(path, text string) { errs = append(errs, path+": "+text) }
	if !isV2(cfg) {
		bad("ha.mode", "split needs schema_version: 2 (Q-HA-48)")
	}
	if has(ha, "vip") {
		bad("ha.vip", "not used with ha.mode: split: the VIPs are in ha.slices (R-SPLIT-1)")
	}
	if hw, ok := get(ha, "wan").(dict); ok && get(hw, "shared") == true {
		bad("ha.wan.shared", "not available with ha.mode: split (R-SPLIT-1)")
	}
	if w, ok := get(cfg, "wan").(dict); ok {
		if !isStr(getd(w, "mode", "gateway"), "gateway") {
			bad("wan.mode", "ha.mode: split needs wan.mode gateway (R-SPLIT-1)")
		}
		if truthy(get(w, "ipv6")) {
			bad("wan.ipv6", "not supported with ha.mode: split yet (R-SPLIT-1)")
		}
		if truthy(get(w, "shaping")) {
			bad("wan.shaping", "not supported with ha.mode: split yet: both nodes carry traffic, R-HA-40 shapes the active node only (R-SPLIT-1)")
		}
	}
	zones := splitZones(cfg)
	for _, z := range relayZones(cfg) {
		if truthy(get(z.d, "ipv6")) {
			bad(z.path+".ipv6", "not supported with ha.mode: split yet (R-SPLIT-1)")
		}
	}
	list, isList := get(ha, "slices").([]any)
	switch {
	case !has(ha, "slices"):
		bad("ha.slices", "required with ha.mode: split")
	case !isList || len(list) < 2:
		bad("ha.slices", fmt.Sprintf("must be a list of at least 2 slices (one per node), at most %d", MaxSlices))
	case len(list) > MaxSlices:
		bad("ha.slices", fmt.Sprintf("at most %d slices", MaxSlices))
	}
	if !intIn(getd(ha, "vrid", int64(10)), 1, int64(255-max(len(list), 1)+1)) {
		bad("ha.vrid", fmt.Sprintf("with %d slices the VRIDs ha.vrid to ha.vrid+%d must be within 1-255", len(list), max(len(list)-1, 0)))
	}
	if len(errs) > 0 || !isList {
		return doc, errs
	}

	var slices []*splitSlice
	names := map[string]bool{}
	seenIP := map[netip.Addr]string{}
	owners := map[string]int{}
	for i, e := range list {
		p := fmt.Sprintf("ha.slices[%d]", i)
		d, ok := e.(dict)
		if !ok {
			bad(p, "must be a mapping")
			continue
		}
		for _, k := range d.Keys() {
			if !inKeys([]string{"name", "owner", "lan", "wan", "ranges", "reservations"}, k) {
				bad(p+"."+pystr(k), "unknown key")
			}
		}
		s := &splitSlice{lan: map[string]iface{}, ranges: map[string]ipRange{}}
		if n := get(d, "name"); !matchStr(reSliceName, n) {
			bad(p+".name", "required: lowercase letters, digits and hyphens, at most 15, starting with a letter")
		} else {
			s.name = n.(string)
			if names[s.name] {
				bad(p+".name", "'"+s.name+"' is used by another slice")
			}
			names[s.name] = true
		}
		if o := get(d, "owner"); !isStr(o, "primary", "secondary") {
			bad(p+".owner", "must be 'primary' or 'secondary': the node that carries the slice in normal operation")
		} else {
			s.owner = o.(string)
			owners[s.owner]++
		}
		claim := func(path string, v iface) {
			if prev, dup := seenIP[v.ip]; dup {
				bad(path, fmt.Sprintf("%s is a VIP of two slices (%s and %s)", v.ip, prev, p))
			}
			seenIP[v.ip] = p
		}
		lm, ok := get(d, "lan").(dict)
		if !ok || lm.Len() == 0 {
			bad(p+".lan", "required: a mapping from each LAN zone to the slice's VIP in it")
		} else {
			for _, k := range lm.Keys() {
				zn, _ := k.(string)
				path := p + ".lan." + zn
				z := zoneByName(zones, zn)
				if z == nil {
					bad(path, "no such zone")
					continue
				}
				res := parseIface4(get(lm, zn))
				if res.err != "" {
					bad(path, res.err)
					continue
				}
				v := res.v
				switch {
				case z.net.IsValid() && v.net != z.net:
					bad(path, fmt.Sprintf("%s must be in %s with the same prefix (the zone's address network)", v, z.net))
				case v.isNetOrBroadcast():
					bad(path, "is the network/broadcast address")
				case containsAddr(z.addrs, v.ip):
					bad(path, v.ip.String()+" is the node's own address in the zone")
				default:
					claim(path, v)
				}
				s.lan[zn] = v
			}
			for _, z := range zones {
				if _, ok := s.lan[z.name]; !ok {
					bad(p+".lan", "no VIP for zone "+z.name+": every slice has a VIP in every LAN zone")
				}
			}
		}
		if has(d, "wan") {
			res := parseIface4(get(d, "wan"))
			if res.err != "" {
				bad(p+".wan", res.err)
			} else {
				v := res.v
				s.wan = &v
				if wa, ok := get(cfg, "wan").(dict); ok {
					if wres := parseIface4(get(wa, "address")); wres.err == "" {
						switch {
						case v.net != wres.v.net:
							bad(p+".wan", fmt.Sprintf("%s must be in %s with the same prefix", v, wres.v.net))
						case v.ip == wres.v.ip:
							bad(p+".wan", "must differ from wan.address")
						case truthy(get(wa, "gateway")) && v.ip.String() == pystr(get(wa, "gateway")):
							bad(p+".wan", "same as wan.gateway")
						default:
							claim(p+".wan", v)
						}
					}
				}
			}
		}
		if has(d, "ranges") {
			if rm, ok := get(d, "ranges").(dict); !ok {
				bad(p+".ranges", "must be a mapping from a LAN zone to \"<first> - <last>\"")
			} else {
				for _, k := range rm.Keys() {
					zn, _ := k.(string)
					path := p + ".ranges." + zn
					z := zoneByName(zones, zn)
					res := parseRange(get(rm, zn))
					switch {
					case z == nil:
						bad(path, "no such zone")
					case res.err != "":
						bad(path, res.err)
					case !z.dhcpOn || z.rng == nil:
						bad(path, "zone "+zn+" has no DHCP range to divide (lan.dhcp.range)")
					case res.v.lo.Compare(z.rng.lo) < 0 || res.v.hi.Compare(z.rng.hi) > 0:
						bad(path, fmt.Sprintf("%s - %s is outside the zone's lan.dhcp.range %s - %s", res.v.lo, res.v.hi, z.rng.lo, z.rng.hi))
					default:
						s.ranges[zn] = res.v
					}
				}
			}
		}
		if has(d, "reservations") {
			rl, ok := get(d, "reservations").([]any)
			if !ok {
				bad(p+".reservations", "must be a list of reserved addresses")
			}
			for j, rv := range rl {
				res := parseIP4(rv)
				path := fmt.Sprintf("%s.reservations[%d]", p, j)
				if res.err != "" {
					bad(path, res.err)
					continue
				}
				found := false
				for _, z := range zones {
					found = found || z.rsv[res.v]
				}
				if !found {
					bad(path, res.v.String()+" is not the address of a lan.dhcp.reservations entry")
				}
				s.rsvs = append(s.rsvs, res.v)
			}
		}
		slices = append(slices, s)
	}
	if owners["primary"] == 0 || owners["secondary"] == 0 {
		bad("ha.slices", "each node owns at least one slice: owner primary and owner secondary must both appear (R-SPLIT-2)")
	}
	// the WAN VIP is on every slice or on none: a slice without one has no address for the NAT of its clients
	nWan := 0
	for _, s := range slices {
		if s.wan != nil {
			nWan++
		}
	}
	if nWan != 0 && nWan != len(slices) {
		bad("ha.slices", "a WAN VIP (wan) is on every slice or on none (R-SPLIT-6)")
	}
	// client assignment (R-SPLIT-3): the ranges of two slices do not overlap, hold no VIP and no node address; a reservation is named by one slice,
	// and not by one other than the owner of the range it lies in
	for _, z := range zones {
		for i, a := range slices {
			ra, ok := a.ranges[z.name]
			if !ok {
				continue
			}
			for _, b := range slices[i+1:] {
				if rb, ok := b.ranges[z.name]; ok && ra.lo.Compare(rb.hi) <= 0 && rb.lo.Compare(ra.hi) <= 0 {
					bad("ha.slices", fmt.Sprintf("the ranges of slices %s and %s overlap in zone %s", a.name, b.name, z.name))
				}
			}
			for _, b := range slices {
				if v, ok := b.lan[z.name]; ok && ra.lo.Compare(v.ip) <= 0 && v.ip.Compare(ra.hi) <= 0 {
					bad("ha.slices", fmt.Sprintf("the range of slice %s in zone %s contains the VIP %s of slice %s", a.name, z.name, v.ip, b.name))
				}
			}
			for _, ad := range z.addrs {
				if ra.lo.Compare(ad) <= 0 && ad.Compare(ra.hi) <= 0 {
					bad("ha.slices", fmt.Sprintf("the range of slice %s in zone %s contains the node address %s", a.name, z.name, ad))
				}
			}
		}
	}
	named := map[netip.Addr]string{}
	for _, s := range slices {
		for _, ip := range s.rsvs {
			if prev, dup := named[ip]; dup && prev != s.name {
				bad("ha.slices", fmt.Sprintf("the reservation %s is named by slices %s and %s", ip, prev, s.name))
			}
			named[ip] = s.name
			for _, z := range zones {
				for _, o := range slices {
					if r, ok := o.ranges[z.name]; ok && o != s && r.lo.Compare(ip) <= 0 && ip.Compare(r.hi) <= 0 {
						bad("ha.slices", fmt.Sprintf("the reservation %s is named by slice %s but lies in the range of slice %s", ip, s.name, o.name))
					}
				}
			}
		}
	}
	if len(errs) > 0 {
		return doc, errs
	}

	// the desugared form: slice 0's VIPs are ha.vip.lan, ha.vip.wan and the first of each ha.vip.zones list; every other slice's VIP is a secondary (zone 0, WAN) or a zone VIP
	vip := config.NewMap()
	secondary := []any{}
	zoneVips := config.NewMap()
	for zi, z := range zones {
		var zl []any
		for si, s := range slices {
			v := s.lan[z.name]
			switch {
			case zi == 0 && si == 0:
				vip.Set("lan", v.String())
			case zi == 0:
				secondary = append(secondary, v.String())
			default:
				zl = append(zl, v.String())
			}
		}
		if zi > 0 {
			zoneVips.Set(z.name, zl)
		}
	}
	for si, s := range slices {
		switch {
		case s.wan == nil:
		case si == 0:
			vip.Set("wan", s.wan.String())
		default:
			secondary = append(secondary, s.wan.String())
		}
	}
	if len(secondary) > 0 {
		vip.Set("secondary", secondary)
	}
	if zoneVips.Len() > 0 {
		vip.Set("zones", zoneVips)
	}
	nha := config.NewMap()
	for _, k := range ha.Keys() {
		v, _ := ha.Get(k)
		nha.Set(k, v)
	}
	nha.Set("vip", vip)
	ncfg := config.NewMap()
	for _, k := range cfg.Keys() {
		v, _ := cfg.Get(k)
		ncfg.Set(k, v)
	}
	ncfg.Set("ha", nha)
	return ncfg, nil
}
