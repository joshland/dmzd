// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// The network plan (R-WEB-17). Each network is written once, as a base with its CIDR ("10.10.0.0/24"); a node then types only the
// variable octets of its own addresses ("1"). The server joins the two, so the page needs no script to be right, and a post that
// carries the full field (the older shape, `lan_address`) still works: the join only happens when the `_host` field is there.

// planField is one address field the plan can build: the form field it fills, the base it hangs off, and whether it is a CIDR.
type planField struct {
	Field string // the form field the joined address is written to
	Base  string // the posted field that holds the network ("lan_base")
	CIDR  bool   // the joined address carries the network's length
	V6    bool   // the base is an IPv6 /64 and the host part is the low 64 bits (R-WEB-18)
}

// planFields are every address the plan builds. The host field is Field + "_host".
var planFields = []planField{
	{"wan_address", "wan_base", true, false},
	{"vip_wan", "wan_base", true, false},
	{"lan_address", "lan_base", true, false},
	{"vip_lan", "lan_base", true, false},
	{"peer_lan", "lan_base", false, false},
	{"witness", "lan_base", false, false},
	{"dhcp_from", "lan_base", false, false},
	{"dhcp_to", "lan_base", false, false},
	{"ha_address", "ha_base", true, false},
	{"ha_peer", "ha_base", false, false},
	{"zone1_address", "zone1_base", true, false},
	{"zone1_dhcp_from", "zone1_base", false, false},
	{"zone1_dhcp_to", "zone1_base", false, false},
	{"zone2_address", "zone2_base", true, false},
	{"zone2_dhcp_from", "zone2_base", false, false},
	{"zone2_dhcp_to", "zone2_base", false, false},
	{"lan_v6_address", "lan_v6_prefix", true, true},
	{"vip_lan6", "lan_v6_prefix", true, true},
	{"zone1_v6_address", "zone1_v6_prefix", true, true},
	{"zone2_v6_address", "zone2_v6_prefix", true, true},
}

// planExtra are posted fields that are not Form fields but that the page needs back (the save step reposts them).
var planExtra = []string{"wan_base", "lan_base", "ha_base", "zone1_base", "zone2_base", "wan_mode",
	"v6_mode", "v6_wan", "v6_lan", "v6_zone1", "v6_zone2", "wan_v6_mode", "wan_v6_address", "wan_v6_gateway",
	"lan_v6_prefix", "zone1_v6_prefix", "zone2_v6_prefix"}

// fixedOctets is how many leading octets of a network the admin does not type: those its prefix covers, at least one and at most
// three. A /24 or a /29 fixes three ("10.10.0."), a /16 two ("10.10."), so a /16 host is typed as "0.1".
func fixedOctets(p netip.Prefix) int {
	n := p.Bits() / 8
	return min(3, max(1, n))
}

// Prefix is the fixed text before the typed octets of a network: "10.10.0." for 10.10.0.0/24. It is "" for a base that does not parse.
func Prefix(base string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(base))
	if err != nil || !p.Addr().Is4() {
		return ""
	}
	o := strings.Split(p.Masked().Addr().String(), ".")
	return strings.Join(o[:fixedOctets(p)], ".") + "."
}

// PrefixLen is the length text after a CIDR address of a network: "/24".
func PrefixLen(base string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(base))
	if err != nil {
		return ""
	}
	return "/" + strconv.Itoa(p.Bits())
}

// JoinAddr is the address of a host part on a base network. With cidr the network's length is added. It returns "" when there is no
// host part, and the host part as typed when the base does not parse (the form checks then name the field).
func JoinAddr(base, host string, cidr bool) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	pre := Prefix(base)
	if pre == "" {
		return host
	}
	if cidr {
		return pre + host + PrefixLen(base)
	}
	return pre + host
}

// expandPlan returns the posted values with every `_host` field joined to its base. A field with no host part keeps the value it was
// posted with. A static/dhcp choice for the WAN decides the WAN address: dhcp is never joined.
func expandPlan(p url.Values) url.Values {
	e := url.Values{}
	for k, v := range p {
		e[k] = append([]string(nil), v...)
	}
	for _, f := range planFields {
		if h := strings.TrimSpace(p.Get(f.Field + "_host")); h != "" {
			if f.V6 {
				e.Set(f.Field, JoinAddr6(p.Get(f.Base), h))
			} else {
				e.Set(f.Field, JoinAddr(p.Get(f.Base), h, f.CIDR))
			}
		}
	}
	if p.Get("topology") == SharedHA {
		e.Set("wan_address", "dhcp") // a shared-WAN pair takes its WAN address from the ISP (R-WEB-6)
	} else {
		switch p.Get("wan_mode") {
		case "dhcp":
			e.Set("wan_address", "dhcp")
		case "static":
			if e.Get("wan_address") == "dhcp" {
				e.Set("wan_address", "")
			}
		}
	}
	return e
}

// Plan is the plan fields as the page shows them: the values the admin posted, or the first-visit defaults.
type Plan map[string]string

// defaultPlan is what the page shows on a first visit: the same single-node defaults as defaultForm, written as base and host.
func defaultPlan() Plan {
	return Plan{
		"wan_mode": "dhcp", "wan_base": "", "wan_address_host": "",
		"lan_base": "10.10.0.0/24", "lan_address_host": "1", "dhcp_from_host": "100", "dhcp_to_host": "253",
		"ha_base": "192.168.255.0/30", "ha_address_host": "1", "ha_peer_host": "2",
		"vip_lan_host": "254", "v6_mode": "off", "wan_v6_mode": "slaac",
	}
}

// planOf reads the plan fields of a post.
func planOf(p url.Values) Plan {
	out := Plan{}
	for _, f := range planFields {
		out[f.Field+"_host"] = strings.TrimSpace(p.Get(f.Field + "_host"))
	}
	for _, k := range planExtra {
		out[k] = strings.TrimSpace(p.Get(k))
	}
	for _, k := range peerKeys { // the peer's own fields of a pair (R-WEB-22)
		out["p_"+k] = strings.TrimSpace(p.Get("p_" + k))
	}
	return out
}

// Pre and Len are the template's handles on a base: the fixed text before the typed octets and the length after them.
func (pl Plan) Pre(base string) string { return Prefix(pl[base]) }
func (pl Plan) Len(base string) string { return PrefixLen(pl[base]) }

// hfArg is what the "hf" template needs to draw one host-part input.
type hfArg struct {
	Name, Val, Base, Pre, Len string
	CIDR                      bool
	V6                        bool
}

// hostField is the template function behind a typed-octets input: the field's host part, and the fixed text of its network.
func hostField(p Plan, field, base string, cidr bool) hfArg {
	if strings.HasSuffix(base, "_v6_prefix") {
		return hfArg{Name: field, Val: p[field+"_host"], Base: base, Pre: Prefix6(p[base]), Len: "/64", CIDR: cidr, V6: true}
	}
	return hfArg{Name: field, Val: p[field+"_host"], Base: base, Pre: Prefix(p[base]), Len: PrefixLen(p[base]), CIDR: cidr}
}

// Prefix6 is the fixed text before the host part of an IPv6 /64: "2001:db8:1::" for 2001:db8:1::/64. It is "" for a base that is not an
// IPv6 prefix with its low 64 bits clear (the form checks then name the prefix).
func Prefix6(base string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(base))
	if err != nil || !p.Addr().Is6() || p.Bits() != 64 {
		return ""
	}
	s := p.Masked().Addr().String()
	if !strings.HasSuffix(s, "::") {
		return ""
	}
	return s
}

// JoinAddr6 is the address of a host part (the low 64 bits, e.g. "2" or "0:2") in an IPv6 /64, with the length: "2001:db8:1::2/64". It
// returns "" with no host part, and the host as typed when the base is not a /64 it can join.
func JoinAddr6(base, host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	pre := Prefix6(base)
	if pre == "" {
		return host
	}
	return pre + host + "/64"
}

// v6Enabled says whether IPv6 is on for a row (wan, lan, zone1, zone2): on for every row when the choice is "all", for the ticked rows when
// it is "choose", for none otherwise. The WAN of a pair is never on: the schema takes only a 6in4 tunnel there, which the form does not draw.
func v6Enabled(p url.Values, row string) bool {
	if row == "wan" && p.Get("topology") != Standalone {
		return false
	}
	switch p.Get("v6_mode") {
	case "all":
		return true
	case "choose":
		return p.Get("v6_"+row) == "on"
	}
	return false
}
