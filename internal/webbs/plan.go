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
}

// planFields are every address the plan builds. The host field is Field + "_host".
var planFields = []planField{
	{"wan_address", "wan_base", true},
	{"vip_wan", "wan_base", true},
	{"lan_address", "lan_base", true},
	{"vip_lan", "lan_base", true},
	{"peer_lan", "lan_base", false},
	{"witness", "lan_base", false},
	{"dhcp_from", "lan_base", false},
	{"dhcp_to", "lan_base", false},
	{"ha_address", "ha_base", true},
	{"ha_peer", "ha_base", false},
	{"zone1_address", "zone1_base", true},
	{"zone1_dhcp_from", "zone1_base", false},
	{"zone1_dhcp_to", "zone1_base", false},
	{"zone2_address", "zone2_base", true},
	{"zone2_dhcp_from", "zone2_base", false},
	{"zone2_dhcp_to", "zone2_base", false},
}

// planExtra are posted fields that are not Form fields but that the page needs back (the save step reposts them).
var planExtra = []string{"wan_base", "lan_base", "ha_base", "zone1_base", "zone2_base", "wan_mode"}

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
			e.Set(f.Field, JoinAddr(p.Get(f.Base), h, f.CIDR))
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
		"vip_lan_host": "254",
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
	return out
}

// Pre and Len are the template's handles on a base: the fixed text before the typed octets and the length after them.
func (pl Plan) Pre(base string) string { return Prefix(pl[base]) }
func (pl Plan) Len(base string) string { return PrefixLen(pl[base]) }

// hfArg is what the "hf" template needs to draw one host-part input.
type hfArg struct {
	Name, Val, Base, Pre, Len string
	CIDR                      bool
}

// hostField is the template function behind a typed-octets input: the field's host part, and the fixed text of its network.
func hostField(p Plan, field, base string, cidr bool) hfArg {
	return hfArg{Name: field, Val: p[field+"_host"], Base: base, Pre: Prefix(p[base]), Len: PrefixLen(p[base]), CIDR: cidr}
}
