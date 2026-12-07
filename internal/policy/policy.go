// SPDX-License-Identifier: GPL-2.0-only

// Package policy compiles and evaluates VPN policies (spec 08-vpn.md, R-VPN-16 to R-VPN-23).
//
// One list of Steps per policy is the single source of truth: the nftables renderer turns each Step into a rule, and Evaluate walks the
// same steps in the same order, so `dmzctl vpn explain` says what the firewall does (R-VPN-23).
package policy

import (
	"fmt"
	"net/netip"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// PrivateNets are the destinations the `internet` target excludes unless the policy sets internet_allow_private (R-VPN-19).
func PrivateNets() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
	}
}

// Step is one compiled policy step (R-VPN-17).
type Step struct {
	Action       string // permit | deny
	Label        string // human text, also the nft comment
	Rule         *model.Rule
	Default      bool // a default step has no rule
	InternalOnly bool // the `default: allow` step: LAN and non-isolated tunnels only (R-VPN-18)
}

func steps(rules []model.Rule) []Step {
	var out []Step
	for i := range rules {
		r := &rules[i]
		out = append(out, Step{Action: r.Action, Label: r.Describe(), Rule: r})
	}
	return out
}

// OutboundSteps are the steps of the peer-to-destination policy: one per rule, then the default (R-VPN-17).
func OutboundSteps(p *model.Policy) []Step {
	out := steps(p.Rules)
	if p.Default == "allow" {
		out = append(out, Step{Action: "permit", Label: "default allow (internal destinations only)", Default: true, InternalOnly: true})
	}
	return append(out, Step{Action: "deny", Label: "default deny", Default: true})
}

// InboundSteps are the steps of the destination's inbound policy (R-VPN-20).
func InboundSteps(p *model.Policy) []Step {
	out := steps(p.InboundRules)
	if p.InboundDefault == "allow" {
		return append(out, Step{Action: "permit", Label: "default allow", Default: true})
	}
	return append(out, Step{Action: "deny", Label: "default deny", Default: true})
}

// Decision is the verdict of Evaluate (R-VPN-22).
type Decision struct {
	Allowed   bool
	DstClass  string // lan | tunnel:<name> | internet
	Step      *Step
	StepIndex int // 1-based; 0 = none
	NAT       string
	Path      string
	Notes     []string
}

// Classify says where the kernel would send a packet for dst: "lan", "tunnel:<name>" or "internet" (R-VPN-19).
func Classify(m *model.Model, dst netip.Addr) string {
	for _, n := range m.LanNetworks() {
		if n.Contains(dst) {
			return "lan"
		}
	}
	for _, t := range m.PolicyTunnels() {
		for _, n := range t.Networks() {
			if n.Contains(dst) {
				return "tunnel:" + t.Name
			}
		}
		if t.Addr.Net.Contains(dst) {
			return "tunnel:" + t.Name
		}
	}
	return "internet"
}

func protoMatch(r *model.Rule, proto string) bool {
	return r.Proto == nil || *r.Proto == "" || *r.Proto == proto
}

func portsMatch(r *model.Rule, port int64) bool {
	if len(r.Ports) == 0 {
		return true
	}
	if port == 0 {
		return false
	}
	for _, p := range r.Ports {
		if p[0] <= port && port <= p[1] {
			return true
		}
	}
	return false
}

func inAny(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func ruleMatchesDst(m *model.Model, r *model.Rule, dst netip.Addr, dclass string, p *model.Policy, proto string, port int64) bool {
	if !(protoMatch(r, proto) && portsMatch(r, port)) {
		return false
	}
	switch r.Kind {
	case "lan":
		return dclass == "lan"
	case "net":
		pf, _ := r.Value.(netip.Prefix)
		return pf.Contains(dst)
	case "tunnel":
		name, _ := r.Value.(string)
		t := m.PolicyTunnel(name)
		return t != nil && inAny(t.Networks(), dst)
	case "internet":
		if dclass != "internet" {
			return false
		}
		return p.InternetAllowPrivate || !inAny(PrivateNets(), dst)
	}
	return false
}

// Evaluate evaluates peer -> dst by walking the steps of the nft chains (R-VPN-22, R-VPN-23). peer may be nil for the tunnel-level
// policy. proto is "tcp" by convention; port 0 means none given.
func Evaluate(m *model.Model, t *model.Tunnel, peer *model.Peer, dst netip.Addr, proto string, port int64) Decision {
	p := &t.Policy
	if peer != nil {
		p = t.EffectivePolicy(peer)
	}
	dclass := Classify(m, dst)
	ns := m.NsOf(t)
	d := Decision{DstClass: dclass}
	srcKind := "tunnel policy"
	if peer != nil && peer.Policy != nil {
		srcKind = "peer policy"
	}

	if dclass == "tunnel:"+t.Name { // same-tunnel destinations never reach the main namespace
		if t.ClientIsolation {
			d.Notes = append(d.Notes, "destination is on the same tunnel: dropped inside the namespace (client_isolation: true)")
			d.Path = fmt.Sprintf("%s -> netns %s (dropped)", t.Name, ns.Name)
			return d
		}
		d.Allowed = true
		d.Notes = append(d.Notes, "same tunnel, client_isolation: false: forwarded inside the namespace, the firewall policy does not apply")
		d.Path = fmt.Sprintf("%s -> netns %s -> %s", t.Name, ns.Name, t.Name)
		return d
	}

	ss := OutboundSteps(p)
	for i := range ss {
		st := &ss[i]
		var hit bool
		if st.Default {
			hit = true
			if st.InternalOnly {
				ok := dclass == "lan"
				if len(dclass) > 7 && dclass[:7] == "tunnel:" {
					ok = !t.Isolated && !m.PolicyTunnel(dclass[7:]).Isolated
				}
				hit = ok
			}
		} else {
			hit = ruleMatchesDst(m, st.Rule, dst, dclass, p, proto, port)
		}
		if hit {
			d.Step, d.StepIndex = st, i+1
			d.Allowed = st.Action == "permit"
			d.Notes = append(d.Notes, fmt.Sprintf("%s, step %d: %s", srcKind, i+1, st.Label))
			break
		}
	}
	if d.Step == nil {
		d.Step = &ss[len(ss)-1]
	}

	if d.Allowed && len(dclass) > 7 && dclass[:7] == "tunnel:" { // R-VPN-20: the destination tunnel's inbound policy has its say too
		other := m.PolicyTunnel(dclass[7:])
		var dpeer *model.Peer
		for _, q := range other.Peers {
			if q.Policy != nil && inAny(q.Networks(), dst) {
				dpeer = q
				break
			}
		}
		ipol := &other.Policy
		where := "tunnel " + other.Name
		if dpeer != nil {
			ipol = other.EffectivePolicy(dpeer)
			where = fmt.Sprintf("%s (%s)", dpeer.Name, other.Name)
		}
		src := t.Networks()
		if peer != nil {
			src = peer.Networks()
		}
		for i, st := range InboundSteps(ipol) {
			if r := st.Rule; r != nil {
				if !(protoMatch(r, proto) && portsMatch(r, port)) {
					continue
				}
				hit := false
				switch r.Kind {
				case "tunnel":
					hit = r.Value == any(t.Name)
				case "net":
					pf, _ := r.Value.(netip.Prefix)
					for _, n := range src {
						if n.Overlaps(pf) {
							hit = true
						}
					}
				}
				if !hit {
					continue
				}
			}
			d.Allowed = st.Action == "permit"
			d.Notes = append(d.Notes, fmt.Sprintf("inbound policy of %s, step %d: %s", where, i+1, st.Label))
			break
		}
	}

	if d.Allowed {
		switch {
		case dclass == "internet":
			eg := p.EgressIP
			if eg == nil {
				eg = m.NatSource()
			}
			if eg != nil {
				d.NAT = "snat -> " + eg.String()
			} else {
				d.NAT = "masquerade -> WAN address"
			}
			d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s (NAT)", t.Name, ns.Name, ns.VethHost(), m.Wan.Name)
		case dclass == "lan":
			out := m.Lan0().Name
			for _, l := range m.Lans {
				if inAny(l.Networks(), dst) {
					out = l.Name
					break
				}
			}
			d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s", t.Name, ns.Name, ns.VethHost(), out)
		default:
			other := dclass[7:]
			d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s -> %s", t.Name, ns.Name, ns.VethHost(),
				m.Namespace(m.PolicyTunnel(other).Namespace).VethHost(), other)
		}
	} else {
		d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main (dropped, logged)", t.Name, ns.Name, ns.VethHost())
	}
	return d
}
