// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// holdPrivate4 and holdPrivate6 are the private ranges the hold admits ssh from on the LAN side (R-FW-42, Q-FW-18): RFC 1918, the carrier-grade NAT range, the
// IPv6 unique-local range and link-local.
var (
	holdPrivate4 = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10")}
	holdPrivate6 = []netip.Prefix{netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10")}
)

// holdLAN6Nets are the IPv6 prefixes of the LAN zones (the zone's own, and its shared one).
func holdLAN6Nets(m *model.Model) []netip.Prefix {
	var out []netip.Prefix
	for _, l := range m.Lans {
		if l.IPv6 != nil && l.IPv6.Prefix.IsValid() {
			out = append(out, l.IPv6.Prefix.Masked())
		}
	}
	return out
}

func holdCovered(ranges []netip.Prefix, p netip.Prefix) bool {
	for _, r := range ranges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// holdSources is the set of sources the hold admits ssh from on the LAN side (R-FW-42): the configured LAN networks always, and, unless firewall.hold_strict,
// the private ranges. A configured network inside a private range adds nothing and is not listed twice. Strict with no network configured falls back to the
// private ranges, so a box that has none yet (a first apply) is not cut off.
func holdSources(m *model.Model, private []netip.Prefix, configured []netip.Prefix, fallback bool) []string {
	var set []netip.Prefix
	if !m.Firewall.HoldStrict || (fallback && len(configured) == 0) {
		set = append(set, private...)
	}
	for _, p := range configured {
		if !holdCovered(set, p) {
			set = append(set, p)
		}
	}
	out := make([]string, len(set))
	for i, p := range set {
		out[i] = p.String()
	}
	return out
}

// holdLANSSH renders the hold's ssh rules for hold_ssh: lan (R-FW-6, R-FW-42): the LAN side, minus the WAN group and the HA link, from the allowed sources; and the
// HA link from its own network and from link-local addresses only (the peer is the only host there, and its link-local address is not known when the hold is
// rendered).
func holdLANSSH(m *model.Model, wanGroup []string) []string {
	exclude := append([]string(nil), wanGroup...)
	haLink := ""
	if m.Ha != nil && m.Ha.Link.Name != "" {
		haLink = m.Ha.Link.Name
		exclude = append(exclude, haLink)
	}
	for _, it := range m.Interfaces { // R-FW-51: a plain interface is no LAN side; the hold admits nothing on it either
		exclude = append(exclude, it.Name)
	}
	c4, c6 := Nets4Of(m.AllClientNets()), holdLAN6Nets(m)
	// strict falls back to the private ranges only when no network at all is configured; an IPv4-only box has no IPv6 rule in strict mode
	none := len(c4) == 0 && len(c6) == 0
	v4 := holdSources(m, holdPrivate4, c4, none)
	v6 := holdSources(m, holdPrivate6, c6, none)
	var out []string
	if len(v4) > 0 {
		out = append(out, fmt.Sprintf("iifname != %s ip saddr { %s } tcp dport 22 accept", fwIfs(exclude), strings.Join(v4, ", ")))
	}
	if len(v6) > 0 {
		out = append(out, fmt.Sprintf("iifname != %s ip6 saddr { %s } tcp dport 22 accept", fwIfs(exclude), strings.Join(v6, ", ")))
	}
	if haLink != "" {
		if a := m.Ha.Link.Addr; a != nil {
			out = append(out, fmt.Sprintf(`iifname "%s" ip saddr %s tcp dport 22 accept`, haLink, a.Net))
		}
		out = append(out, fmt.Sprintf(`iifname "%s" ip6 saddr fe80::/10 tcp dport 22 accept`, haLink))
	}
	return out
}

// Nets4Of keeps the IPv4 networks of a list.
func Nets4Of(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}
