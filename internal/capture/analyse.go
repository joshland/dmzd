// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Role is what an interface is for.
type Role string

// The roles the analyser knows.
const (
	WAN Role = "wan"
	LAN Role = "lan"
)

// RSTThreshold is the number of TCP resets in one flow that count as a storm.
const RSTThreshold = 5

// Finding is one thing the capture shows, with a pointer to the fix.
type Finding struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"` // "defect", "warn" or "info"
	Summary  string   `json:"summary"`
	Evidence []string `json:"evidence"` // at most 3 examples
	Hint     string   `json:"hint"`
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPrivate reports a source that must be translated before it leaves the
// WAN: RFC 1918, CGNAT or IPv6 ULA. Unspecified, link-local and multicast
// addresses are not (DHCP and neighbour traffic is never NATed).
func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsLoopback() {
		return false
	}
	return a.IsPrivate() || cgnat.Contains(a)
}

type flowKey struct {
	proto string
	a, b  string // endpoints "addr|port", a < b
}

func endpoint(a netip.Addr, p int) string { return fmt.Sprintf("%s|%d", a, p) }

// keyOf returns the flow key and whether the packet runs from a to b.
func keyOf(p Packet) (flowKey, bool) {
	x, y := endpoint(p.Src, p.SrcPort), endpoint(p.Dst, p.DstPort)
	if x < y {
		return flowKey{p.Proto, x, y}, true
	}
	return flowKey{p.Proto, y, x}, false
}

func describe(p Packet) string {
	s := fmt.Sprintf("%s %s", p.Iface, p.Proto)
	if p.Dir != "" {
		s += " " + p.Dir
	}
	src, dst := p.Src.String(), p.Dst.String()
	if p.SrcPort != 0 || p.DstPort != 0 {
		src, dst = fmt.Sprintf("%s:%d", src, p.SrcPort), fmt.Sprintf("%s:%d", dst, p.DstPort)
	}
	s += " " + src + " > " + dst
	if p.Flags != "" {
		s += " [" + p.Flags + "]"
	}
	if p.ICMP != "" {
		s += " " + p.ICMP
	}
	return s
}

func capEvidence(e []string) []string {
	if len(e) > 3 {
		return e[:3]
	}
	return e
}

// Context is what the analyser knows of the box besides the packets.
type Context struct {
	Roles     map[string]Role // an interface name to its role; an interface not in the map is neither WAN nor LAN
	VIPs      []netip.Addr    // the LAN VIPs of the zones Kea serves (R-DHCP-15); none without HA
	Conntrack []ConntrackEntry
}

// Analyse turns packets and the roles of the interfaces into findings, most
// serious first. roles maps an interface name to its role; an interface not
// in the map is analysed as neither WAN nor LAN.
func Analyse(pkts []Packet, roles map[string]Role) []Finding {
	return AnalyseCtx(pkts, Context{Roles: roles})
}

// AnalyseCtx is Analyse with what the box knows: the LAN VIPs (the dhcp-to-vip finding, R-DHCP-15) and the conntrack entries of the captured flows
// (conntrack-no-nat and conntrack-unreplied, R-AI-12).
func AnalyseCtx(pkts []Packet, cx Context) []Finding {
	roles := cx.Roles
	var out []Finding

	// missing-nat: a private source leaving the WAN (R-NAT-8).
	var nat []string
	unknownDir := false
	for _, p := range pkts {
		if roles[p.Iface] == WAN && p.Dir != "in" && isPrivate(p.Src) && !isPrivate(p.Dst) {
			nat = append(nat, describe(p))
			if p.Dir == "" {
				unknownDir = true
			}
		}
	}
	if len(nat) > 0 {
		sev, how := "defect", "leaving"
		if unknownDir {
			sev, how = "warn", "seen on"
		}
		hint := "A LAN source reached the WAN without NAT (the case of report-84). dmzd drops it at the nat_guard rule (R-NAT-8) " +
			"and heals the conntrack entry that skipped NAT (R-NAT-9); look at the nat_leak counter, run `dmzctl doctor` " +
			"(R-NAT-10) and `dmzctl conn nat-heal`. If the counter does not rise, check that the lan -> wan NAT rule is rendered (R-NAT-3)."
		if unknownDir {
			hint += " The direction was not captured: repeat with direction out to be sure it is not inbound."
		}
		out = append(out, Finding{
			ID: "missing-nat", Severity: sev,
			Summary:  fmt.Sprintf("%d packet(s) with a private source address %s the WAN: the source was not translated", len(nat), how),
			Evidence: capEvidence(nat),
			Hint:     hint,
		})
	}

	// Flows.
	type flow struct {
		fwd, rev, rst int
		first         Packet
	}
	flows := map[flowKey]*flow{}
	var order []flowKey
	var unreach []string
	for _, p := range pkts {
		if p.Proto == "icmp" || p.Proto == "icmp6" {
			if strings.Contains(p.ICMP, "unreachable") {
				unreach = append(unreach, describe(p))
			}
			continue
		}
		if p.Proto != "tcp" && p.Proto != "udp" {
			continue
		}
		k, fwd := keyOf(p)
		f := flows[k]
		if f == nil {
			f = &flow{first: p}
			flows[k] = f
			order = append(order, k)
		}
		if fwd {
			f.fwd++
		} else {
			f.rev++
		}
		if p.Proto == "tcp" && strings.Contains(p.Flags, "R") {
			f.rst++
		}
	}

	var storm, noReply []string
	for _, k := range order {
		f := flows[k]
		if f.rst >= RSTThreshold {
			storm = append(storm, fmt.Sprintf("%d resets in %s", f.rst, describe(f.first)))
		}
		if f.fwd+f.rev >= 2 && (f.fwd == 0 || f.rev == 0) && f.rst == 0 {
			noReply = append(noReply, fmt.Sprintf("%d packet(s), one direction only: %s", f.fwd+f.rev, describe(f.first)))
		}
	}
	if len(storm) > 0 {
		out = append(out, Finding{
			ID: "rst-storm", Severity: "warn",
			Summary:  fmt.Sprintf("%d flow(s) with %d or more TCP resets", len(storm), RSTThreshold),
			Evidence: capEvidence(storm),
			Hint:     "Resets mean the far end or a firewall refuses the connection. A reset from the box itself is a reject rule (`dmzctl doctor`, the policy counters); one from the far side is the service or its own firewall.",
		})
	}

	// not-forwarded: seen entering on a LAN interface towards a public
	// destination, never seen on a WAN interface (the destination survives
	// NAT, so it is the key). Only when the capture holds a WAN packet at all.
	wanDst := map[string]bool{}
	hasWAN := false
	for _, p := range pkts {
		if roles[p.Iface] == WAN {
			hasWAN = true
			wanDst[p.Proto+"|"+endpoint(p.Dst, p.DstPort)] = true
		}
	}
	var nf []string
	seen := map[string]bool{}
	for _, p := range pkts {
		if !hasWAN || roles[p.Iface] != LAN || p.Dir == "out" || isPrivate(p.Dst) || p.Dst.IsMulticast() || p.Dst.IsLinkLocalUnicast() {
			continue
		}
		if p.Proto == "other" {
			continue
		}
		k := p.Proto + "|" + endpoint(p.Dst, p.DstPort)
		if !wanDst[k] && !seen[k] {
			seen[k] = true
			nf = append(nf, describe(p))
		}
	}
	if len(nf) > 0 {
		out = append(out, Finding{
			ID: "not-forwarded", Severity: "warn",
			Summary:  fmt.Sprintf("%d flow(s) came in on a LAN interface and were not seen on the WAN", len(nf)),
			Evidence: capEvidence(nf),
			Hint:     "Dropped or routed elsewhere on the box: a filter drop (the forward policy counters, `dmzctl doctor`), a missing or wrong route (`ip route get DST from SRC`), or a policy route to a tunnel. Check that the WAN capture covered the same hosts.",
		})
	}

	if len(noReply) > 0 {
		out = append(out, Finding{
			ID: "no-reply", Severity: "info",
			Summary:  fmt.Sprintf("%d flow(s) with packets in one direction only", len(noReply)),
			Evidence: capEvidence(noReply),
			Hint:     "Sent but never answered during the capture: the upstream or the far end does not reply, the reply took another path, or the capture was too short. With one interface only, the reply may be on the other one.",
		})
	}
	if len(unreach) > 0 {
		out = append(out, Finding{
			ID: "icmp-unreachable", Severity: "warn",
			Summary:  fmt.Sprintf("%d ICMP unreachable message(s)", len(unreach)),
			Evidence: capEvidence(unreach),
			Hint:     "The destination, port or route is refused or missing: a closed port or filter at the far end, no route on a router on the path, or an MTU problem (fragmentation needed).",
		})
	}
	out = append(out, dhcpToVIP(pkts, cx.VIPs)...)
	out = append(out, inboundNotForwarded(pkts, roles)...)
	out = append(out, conntrackFindings(cx.Conntrack)...)
	rank := map[string]int{"defect": 0, "warn": 1, "info": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out
}
