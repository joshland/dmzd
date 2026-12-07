// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// BGP loop protection (R-BGP-11 to R-BGP-14, R-RTG-12 to R-RTG-14; Q-RTG-7 provisional): what every BGP session of dmzd does on import whatever the admin wrote.
// The guards come first and the admin's filter or declared set second, so a filter can only narrow what the guards let through.

// birdMartians are the prefixes no peer may announce (and every longer prefix inside them): this network, loopback, link-local, the IETF protocol block, the
// documentation blocks, the benchmark block, multicast and the reserved class E. RFC 1918 and 100.64.0.0/10 are NOT here: private site networks are the normal case.
var birdMartians = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}

// defaultMaxPrefixes is the limit of accepted prefixes per neighbor when none is configured (R-BGP-13, R-RTG-13).
const defaultMaxPrefixes = 1000

// birdOwnNets are the networks this box is attached to: every LAN network and the WAN's address network (primary and secondary). A peer announcing one of these (or a
// longer prefix inside it) must never be believed: a learned route would beat or shadow the connected one on the peer side (the colo-wg case) and loop the traffic back.
func birdOwnNets(m *model.Model) []netip.Prefix {
	out := append([]netip.Prefix{}, m.LanNetworks()...)
	add := func(p netip.Prefix) {
		for _, x := range out {
			if x == p {
				return
			}
		}
		out = append(out, p)
	}
	if m.Wan.Addr != nil {
		add(m.Wan.Addr.Net)
	}
	for _, s := range m.Wan.Secondary {
		add(s.Net)
	}
	return out
}

// birdDefineSet renders `define NAME = [ p+, ... ];` (the prefixes and every longer prefix inside them), or "" for no prefix.
func birdDefineSet(name string, nets []string) string {
	if len(nets) == 0 {
		return ""
	}
	return "define " + name + " = [ " + birdPrefixSet(nets, true) + " ];"
}

// birdGuardDefines are the two `define` lines of one config file; prefix tells the file (RTG or VPN) so two files that are both included never define a name twice.
func birdGuardDefines(m *model.Model, prefix string) []string {
	var own []string
	for _, n := range birdOwnNets(m) {
		own = append(own, n.String())
	}
	out := []string{birdDefineSet("DMZ_"+prefix+"_MARTIANS", birdMartians)}
	if d := birdDefineSet("DMZ_"+prefix+"_OWN", own); d != "" {
		out = append(out, d)
	}
	return out
}

// birdImportGuards are the first lines of every import filter: no default route (unless declared), no martian, no network of this box. prefix is as for birdGuardDefines.
func birdImportGuards(m *model.Model, prefix string, allowDefault bool) []string {
	var out []string
	if !allowDefault {
		out = append(out, "    if net = 0.0.0.0/0 then reject;")
	}
	out = append(out, "    if net ~ DMZ_"+prefix+"_MARTIANS then reject;")
	if len(birdOwnNets(m)) > 0 {
		out = append(out, "    if net ~ DMZ_"+prefix+"_OWN then reject;")
	}
	return out
}

// birdImportLimit is the channel line that caps the accepted prefixes of a neighbor: past the limit the session restarts (and the BGP alert fires) instead of the table filling.
func birdImportLimit(n int64) string {
	if n <= 0 {
		n = defaultMaxPrefixes
	}
	return "import limit " + strconv.FormatInt(n, 10) + " action restart;"
}

// birdExportDeclaresBGP reports whether an export filter says in so many words that it announces BGP routes: a rule `source: bgp` that accepts.
func birdExportDeclaresBGP(f model.Filter) bool {
	for _, r := range f.Rules {
		if r.Source == "bgp" && r.Action == "accept" {
			return true
		}
	}
	return false
}

// birdNoReexport is the first line of an export filter that does not declare BGP routes (R-RTG-14): a route learned from one neighbor is never passed to another by accident.
const birdNoReexport = "    if source = RTS_BGP then reject;"
