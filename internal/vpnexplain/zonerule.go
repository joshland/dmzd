// SPDX-License-Identifier: GPL-2.0-only

package vpnexplain

import (
	"net/netip"
	"slices"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// zoneRule is the first enabled user rule on the namespace's zone that matches the flow (R-FW-61): such a rule sits in the forward chain before
// the VPN jumps, so it decides before the policy. nil when none matches. A rule with from_ports never matches here (explain has no source port).
func zoneRule(m *model.Model, ns *model.Namespace, f *flow) *model.FwRule {
	for i := range m.Firewall.Rules {
		r := &m.Firewall.Rules[i]
		if !r.Enabled || !slices.Contains(r.Ifaces, ns.Name) || m.RuleDev(ns.Name) == ns.Name || !r.FromPorts.Empty() {
			continue
		}
		if !ruleProto(r.Proto, f.proto) || !rulePorts(m, r.Ports, f.port) {
			continue
		}
		if !sideHas(m, r.To, []netip.Prefix{netip.PrefixFrom(f.dst, f.dst.BitLen())}) {
			continue
		}
		src := f.nets
		if f.from.IsValid() {
			src = []netip.Prefix{netip.PrefixFrom(f.from, f.from.BitLen())}
		}
		if sideHas(m, r.From, src) {
			return r
		}
	}
	return nil
}

func ruleProto(rp, q string) bool {
	switch rp {
	case "", "any":
		return true
	case "tcp/udp":
		return q == "tcp" || q == "udp"
	}
	return rp == q
}

func rulePorts(m *model.Model, p model.RulePorts, port int64) bool {
	if p.Empty() {
		return true
	}
	if port == 0 {
		return false
	}
	ranges := p.Ranges
	if p.Alias != "" {
		if a := m.Firewall.Alias(p.Alias); a != nil {
			ranges = a.Ports
		}
	}
	for _, r := range ranges {
		if int64(r.Lo) <= port && port <= int64(r.Hi) {
			return true
		}
	}
	return false
}

// sideHas reports that every network of want lies in the side (from or to): any; an address, a network, an alias or an interface's networks;
// `!` inverts. `self` alone matches no forwarded flow.
func sideHas(m *model.Model, s model.RuleSide, want []netip.Prefix) bool {
	if s.Any {
		return true
	}
	if s.Self && len(s.Items) == 0 {
		return false
	}
	var nets []netip.Prefix
	for _, it := range s.Items {
		if a := m.Firewall.Alias(it); a != nil {
			nets = append(nets, a.Nets...)
		} else if n := m.IfaceNets(it); n != nil {
			nets = append(nets, n...)
		} else if p, err := netip.ParsePrefix(it); err == nil {
			nets = append(nets, p.Masked())
		} else if a, err := netip.ParseAddr(it); err == nil {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	in := len(want) > 0
	for _, w := range want {
		covered := false
		for _, n := range nets {
			if n.Bits() <= w.Bits() && n.Contains(w.Addr()) {
				covered = true
				break
			}
		}
		in = in && covered
	}
	return in != s.Neg
}
