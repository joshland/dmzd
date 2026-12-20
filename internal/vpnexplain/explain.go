// SPDX-License-Identifier: GPL-2.0-only

// Package vpnexplain answers "who can reach what" for the VPN policies (spec 08 section 8.7, R-VPN-22 to R-VPN-26): `explain` for one flow,
// the access summary of a peer and the [INTERNET] marker. It walks the policy steps of internal/policy in the order of the nft chains
// (R-VPN-17), so that its verdict is the firewall's; Q-FW-4 settles the places where the formula's explain differs from the formula's nft
// rules (docs/dev/DEVIATIONS.md). The CLI (dmzctl vpn explain | access) calls these functions and prints Format and FormatAccess.
package vpnexplain

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/policy"
)

// Source is what explain starts from: a peer of a tunnel, or (Peer nil) the tunnel-level policy (R-VPN-22).
type Source struct {
	Tunnel *model.Tunnel
	Peer   *model.Peer
}

// FindSource resolves the PEER argument (R-VPN-22): a peer by name (an error when two tunnels have one), else a tunnel name, else an error.
func FindSource(m *model.Model, name string) (Source, error) {
	var hits []Source
	for _, t := range m.PolicyTunnels() {
		for _, p := range t.Peers {
			if p.Name == name {
				hits = append(hits, Source{t, p})
			}
		}
	}
	switch {
	case len(hits) == 0:
		if t := m.PolicyTunnel(name); t != nil {
			return Source{Tunnel: t}, nil
		}
		return Source{}, fmt.Errorf("no peer or tunnel named '%s'", name)
	case len(hits) > 1:
		names := make([]string, len(hits))
		for i, h := range hits {
			names[i] = h.Tunnel.Name
		}
		return Source{}, fmt.Errorf("'%s' is ambiguous: %s", name, strings.Join(names, ", "))
	}
	return hits[0], nil
}

// Who is the name printed before the arrow: the peer's, or `tunnel <t>`.
func (s Source) Who() string {
	if s.Peer != nil {
		return s.Peer.Name
	}
	return "tunnel " + s.Tunnel.Name
}

func (s Source) policy() *model.Policy {
	if s.Peer != nil {
		return s.Tunnel.EffectivePolicy(s.Peer)
	}
	return &s.Tunnel.Policy
}

func (s Source) networks() []netip.Prefix {
	if s.Peer != nil {
		return s.Peer.Networks()
	}
	return s.Tunnel.Networks()
}

// Query is one flow: to Dst, with Proto (tcp, udp or icmp; empty means tcp) and Port (0 = none given). From is the source address of the
// packet (`explain --from IP`, Q-FW-4); the zero Addr leaves it open (see Explain).
type Query struct {
	To    netip.Addr
	Proto string
	Port  int64
	From  netip.Addr
}

// Result is the answer: the verdict with its notes, NAT and path, and the query it answers.
type Result struct {
	Who      string
	Query    Query
	Decision policy.Decision
}

// ExitCode is 0 for ALLOW and 3 for DENY (R-VPN-22).
func (r Result) ExitCode() int {
	if r.Decision.Allowed {
		return 0
	}
	return 3
}

// Format is the text of R-VPN-22, as the formula prints it.
func (r Result) Format() string {
	port := ""
	if r.Query.Port != 0 {
		port = fmt.Sprintf("/%d", r.Query.Port)
	}
	d := r.Decision
	var b strings.Builder
	fmt.Fprintf(&b, "%s -> %s %s%s\n", r.Who, r.Query.To, r.Query.Proto, port)
	for _, n := range d.Notes {
		fmt.Fprintf(&b, "  %s\n", n)
	}
	verdict := "DENY"
	if d.Allowed {
		verdict = "ALLOW"
	}
	fmt.Fprintf(&b, "  => %s   (destination class: %s)\n", verdict, d.DstClass)
	if d.NAT != "" {
		fmt.Fprintf(&b, "  NAT: %s\n", d.NAT)
	}
	fmt.Fprintf(&b, "  path: %s\n", d.Path)
	return b.String()
}

// unit is one policy unit of the firewall: a peer with its own policy, or a tunnel (R-VPN-15). The forward chain and the inbound chains list
// the units of a tunnel in this order.
type unit struct {
	t    *model.Tunnel
	peer *model.Peer
	pol  *model.Policy
}

func unitsOf(t *model.Tunnel) []unit {
	var out []unit
	for _, p := range t.Peers {
		if p.Policy != nil {
			out = append(out, unit{t, p, p.Policy})
		}
	}
	return append(out, unit{t, nil, &t.Policy})
}

// holds reports whether the unit's destination match (`ip daddr <peer networks>` or `@src_<t>`) holds dst.
func (u unit) holds(dst netip.Addr) bool {
	if u.peer != nil {
		return inAny(u.peer.Networks(), dst)
	}
	return inAny(u.t.Networks(), dst)
}

func (u unit) where() string {
	if u.peer != nil {
		return fmt.Sprintf("%s (%s)", u.peer.Name, u.t.Name)
	}
	return "tunnel " + u.t.Name
}

func inAny(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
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

// flow is the packet being evaluated.
type flow struct {
	m     *model.Model
	src   Source
	nets  []netip.Prefix // the networks the source may use
	from  netip.Addr     // the packet's source address, when known
	dst   netip.Addr
	proto string
	port  int64
}

func (f *flow) l4(r *model.Rule) bool { return protoMatch(r, f.proto) && portsMatch(r, f.port) }

// fromMatches is the inbound `from: <cidr>` match (R-VPN-26 case 3, Q-FW-4): nft matches the packet's source address, so with a known
// address the CIDR must contain it. Without one (a site peer, or a tunnel-level query, where the address depends on the packet) the CIDR
// matches when it overlaps any network of the source.
func (f *flow) fromMatches(c netip.Prefix) bool {
	if f.from.IsValid() {
		return c.Contains(f.from)
	}
	for _, n := range f.nets {
		if n.Overlaps(c) {
			return true
		}
	}
	return false
}

// inbound walks the inbound steps of the destination unit (R-VPN-20): the first matching one decides.
func (f *flow) inbound(u unit) (allowed bool, note string) {
	for i, st := range policy.InboundSteps(u.pol) {
		if r := st.Rule; r != nil {
			if !f.l4(r) {
				continue
			}
			hit := false
			switch r.Kind {
			case "tunnel":
				hit = r.Value == any(f.src.Tunnel.Name)
			case "net":
				pf, _ := r.Value.(netip.Prefix)
				hit = f.fromMatches(pf)
			}
			if !hit {
				continue
			}
		}
		return st.Action == "permit", fmt.Sprintf("inbound policy of %s, step %d: %s", u.where(), i+1, st.Label)
	}
	return false, ""
}

// intoUnits hands the packet to the inbound chain of the first unit of t whose destination holds it, as the `counter jump inb_` rules of
// the forward chain do (peers with their own policy first, then the tunnel).
func (f *flow) intoUnits(t *model.Tunnel) (u unit, ok bool) {
	for _, c := range unitsOf(t) {
		if c.holds(f.dst) {
			return c, true
		}
	}
	return unit{}, false
}

// Explain evaluates a flow from src to q.To (R-VPN-22) with the steps and the order of the nft chains (R-VPN-23), where the formula's explain
// and its nft rules differ as Q-FW-4 decides (R-VPN-26):
//
//  1. A `permit <cidr>` rule whose destination is a peer network of another tunnel hands the packet to that tunnel's inbound chain.
//  2. A destination in another tunnel's subnet that is no peer network does not match the `default allow` step (nft matches @lan_nets and
//     the peer networks only), and a `permit <tunnel>` rule does not match it either: it falls to the next step, ending at default deny.
//  3. Inbound `from: <cidr>` matches the packet's source address: q.From, else the address of a client peer; for a site peer or a
//     tunnel-level query it matches when the CIDR overlaps one of the source networks.
//
// Two tunnels that share a namespace are not forwarded to each other inside it (R-VPN-8): the packet is dropped there. A packet that leaves
// through the WAN is NATed only when the source's policy has a `permit internet` rule (R-VPN-21). A q.From that is not a source address of
// the peer (or of a tunnel, for a tunnel-level query) is an error.
func Explain(m *model.Model, src Source, q Query) (Result, error) {
	if q.Proto == "" {
		q.Proto = "tcp"
	}
	t, peer := src.Tunnel, src.Peer
	f := &flow{m: m, src: src, nets: src.networks(), dst: q.To, proto: q.Proto, port: q.Port}
	switch {
	case q.From.IsValid():
		if !inAny(f.nets, q.From) {
			return Result{}, fmt.Errorf("--from: %s is not a source address of %s", q.From, src.Who())
		}
		f.from = q.From
	case peer != nil && !peer.Site() && peer.IP != nil:
		f.from = *peer.IP
	}
	res := Result{Who: src.Who(), Query: q}
	pol := src.policy()
	dclass := policy.Classify(m, q.To)
	ns := m.NsOf(t)
	d := policy.Decision{DstClass: dclass}
	res.Decision = d
	srcKind := "tunnel policy"
	if peer != nil && peer.Policy != nil {
		srcKind = "peer policy"
	}

	if dclass == "tunnel:"+t.Name { // same-tunnel destinations never reach the main namespace
		if t.ClientIsolation {
			d.Notes = append(d.Notes, "destination is on the same tunnel: dropped inside the namespace (client_isolation: true)")
			d.Path = fmt.Sprintf("%s -> netns %s (dropped)", t.Name, ns.Name)
		} else {
			d.Allowed = true
			d.Notes = append(d.Notes, "same tunnel, client_isolation: false: forwarded inside the namespace, the firewall policy does not apply")
			d.Path = fmt.Sprintf("%s -> netns %s -> %s", t.Name, ns.Name, t.Name)
		}
		res.Decision = d
		return res, nil
	}
	if strings.HasPrefix(dclass, "tunnel:") {
		if o := m.PolicyTunnel(dclass[7:]); m.NsOf(o) == ns {
			d.Notes = append(d.Notes, fmt.Sprintf("destination is on tunnel %s, which shares netns %s: tunnels of one namespace are not forwarded to each other (dropped inside the namespace)", o.Name, ns.Name))
			d.Path = fmt.Sprintf("%s -> netns %s (dropped)", t.Name, ns.Name)
			res.Decision = d
			return res, nil
		}
	}

	steps := policy.OutboundSteps(pol)
	var via *model.Tunnel                    // the tunnel whose inbound chain decided
	if zr := zoneRule(m, ns, f); zr != nil { // R-FW-61: a rule on the namespace's zone comes before its policy
		d.Allowed = zr.Action == "pass"
		d.Notes = append(d.Notes, "zone "+ns.Name+", rule "+zr.Label()+": "+zr.Action+" (before the "+srcKind+", R-FW-61)")
		d.Step = &policy.Step{Action: map[bool]string{true: "permit", false: "deny"}[d.Allowed], Label: "zone rule " + zr.Label()}
		steps = nil
	}
steps:
	for i := range steps {
		st := &steps[i]
		note := fmt.Sprintf("%s, step %d: %s", srcKind, i+1, st.Label)
		decide := func(allowed bool) {
			d.Step, d.StepIndex, d.Allowed = st, i+1, allowed
			d.Notes = append(d.Notes, note)
		}
		jump := func(o *model.Tunnel) bool { // the forward chain's jump into the inbound chain; false = no unit holds dst
			u, ok := f.intoUnits(o)
			if !ok {
				return false
			}
			d.Step, d.StepIndex = st, i+1
			d.Notes = append(d.Notes, note)
			allowed, n := f.inbound(u)
			d.Allowed = allowed
			d.Notes = append(d.Notes, n)
			via = o
			return true
		}
		switch {
		case st.Default && st.InternalOnly:
			if inAny(m.LanNetworks(), q.To) {
				decide(true)
				break steps
			}
			if !t.Isolated {
				for _, o := range m.PolicyTunnels() {
					if o.Name != t.Name && !o.Isolated && jump(o) {
						break steps
					}
				}
			}
		case st.Default:
			decide(false)
			break steps
		default:
			r := st.Rule
			if !f.l4(r) {
				continue
			}
			switch r.Kind {
			case "lan":
				if dclass != "lan" {
					continue
				}
			case "internet":
				if dclass != "internet" || (!pol.InternetAllowPrivate && inAny(policy.PrivateNets(), q.To)) {
					continue
				}
			case "net":
				if pf, _ := r.Value.(netip.Prefix); !pf.Contains(q.To) {
					continue
				}
				if r.Action == "permit" {
					for _, o := range m.PolicyTunnels() { // R-VPN-26 case 1
						if o != t && inAny(o.Networks(), q.To) && jump(o) {
							break steps
						}
					}
				}
			case "tunnel":
				o := m.PolicyTunnel(fmt.Sprint(r.Value))
				if o == nil || !inAny(o.Networks(), q.To) {
					continue
				}
				if r.Action == "permit" {
					if jump(o) {
						break steps
					}
					continue // R-VPN-26 case 2
				}
			}
			decide(r.Action == "permit")
			break steps
		}
	}
	if d.Step == nil { // unreachable: default deny always matches
		d.Step = &steps[len(steps)-1]
	}

	switch {
	case !d.Allowed:
		d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main (dropped, logged)", t.Name, ns.Name, ns.VethHost())
	case via != nil:
		d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s -> %s", t.Name, ns.Name, ns.VethHost(), m.NsOf(via).VethHost(), via.Name)
	case dclass == "internet":
		d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s", t.Name, ns.Name, ns.VethHost(), m.Wan.Name)
		if pol.HasInternet() { // R-VPN-21: only a unit with a `permit internet` rule is NATed
			eg := pol.EgressIP
			if eg == nil {
				eg = m.NatSource()
			}
			if eg != nil {
				d.NAT = "snat -> " + eg.String()
			} else {
				d.NAT = "masquerade -> WAN address"
			}
			d.Path += " (NAT)"
		}
	case dclass == "lan":
		out := m.Lan0().Name
		for _, l := range m.Lans {
			if inAny(l.Networks(), q.To) {
				out = l.Name
				break
			}
		}
		d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s", t.Name, ns.Name, ns.VethHost(), out)
	default:
		o := m.PolicyTunnel(dclass[7:])
		d.Path = fmt.Sprintf("%s -> netns %s -> %s -> main -> %s -> %s", t.Name, ns.Name, ns.VethHost(), m.NsOf(o).VethHost(), o.Name)
	}
	res.Decision = d
	return res, nil
}
