// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"

	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// IPsec site-to-site tunnels (R-IPSEC-3, R-IPSEC-5, R-IPSEC-6, R-IPSEC-9). An IPsec tunnel is a Tunnel (so the peer policy, the nft sets and `vpn explain` reach it
// through the one path of the WireGuard tunnels) with IPsec set, kept in Namespace.IPsec and not in Namespace.Tunnels: everything that is WireGuard (keys, listen
// ports, tunnel addresses, enrolment, doctor MTU probes) walks Tunnels and never meets it. The XFRM interface is named exactly the tunnel (Q-VPN-4 d).

// IPsecSpec is what an IPsec tunnel has besides the Tunnel fields.
type IPsecSpec struct {
	Peer          string         // the peer's address or DNS name
	PeerAddr      netip.Addr     // valid when Peer is an address
	Local         string         // node, vip or wan (R-IPSEC-8)
	LocalID       string         // empty: the local address
	RemoteID      string         // empty: the peer
	PSKFile       string         // the pre-shared key file; empty with a certificate
	Cert, Key, CA string         // certificate auth
	IKE, ESP      []string       // proposals; the allow list's defaults when the document gives none (R-IPSEC-12)
	WeakOverride  string         // the weak suite named on purpose
	LocalNets     []netip.Prefix // the traffic selectors
	PeerNets      []netip.Prefix
	IfID          uint32 // R-IPSEC-5
	Initiate      bool   // R-IPSEC-26 (Q-VPN-5 C): this end starts the IKE SA; false: it answers and traps traffic
	Unique        string // R-IPSEC-27: charon's uniqueness policy for the peer identity: no (default), never, keep, replace
}

// Default proposals (R-IPSEC-12).
const (
	IPsecDefaultIKE = "aes256gcm16-prfsha384-ecp384"
	IPsecDefaultESP = "aes256gcm16"
)

// IPsecNamespaceTransitPool is the pool of the transit /30s of namespaces only IPsec creates, bottom up (Q-VPN-4 b).
const IPsecNamespaceTransitPool = "10.99.254.0/24"

// PolicyTunnels are the tunnels of the namespace the peer policy reaches: the WireGuard tunnels, then the IPsec ones, each in file order (R-IPSEC-9).
func (n *Namespace) PolicyTunnels() []*Tunnel {
	if len(n.IPsec) == 0 {
		return n.Tunnels
	}
	return append(append([]*Tunnel{}, n.Tunnels...), n.IPsec...)
}

// PolicyTunnels lists every tunnel of either kind in namespace order: what the firewall policy and `vpn explain` walk (R-IPSEC-9). Tunnels lists the WireGuard ones.
func (m *Model) PolicyTunnels() []*Tunnel {
	var out []*Tunnel
	for _, ns := range m.Namespaces {
		out = append(out, ns.PolicyTunnels()...)
	}
	return out
}

// PolicyTunnel is the tunnel of that name of either kind, or nil.
func (m *Model) PolicyTunnel(name string) *Tunnel {
	for _, t := range m.PolicyTunnels() {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// IPsecTunnels lists the IPsec tunnels in namespace order, then file order within a namespace.
func (m *Model) IPsecTunnels() []*Tunnel {
	var out []*Tunnel
	for _, ns := range m.Namespaces {
		out = append(out, ns.IPsec...)
	}
	return out
}

// IPsecTunnel is the IPsec tunnel of that name, or nil.
func (m *Model) IPsecTunnel(name string) *Tunnel {
	for _, t := range m.IPsecTunnels() {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// IPsecGated reports that the IPsec daemon runs only on the node that holds the tunnels' local address (R-IPSEC-14, R-IPSEC-15): some tunnel's local address is
// the VIP or the shared WAN address. One charon serves every tunnel of the host (R-IPSEC-7), so the others follow it.
func (m *Model) IPsecGated() bool {
	if m.Ha == nil {
		return false
	}
	for _, t := range m.IPsecTunnels() {
		if t.IPsec.Local == "vip" || t.IPsec.Local == "wan" {
			return true
		}
	}
	return false
}

// IPsecLocalAddr is the address charon is told to use as the tunnel's own (R-IPSEC-8); false when the node has none to name (a DHCP WAN under `node`: charon
// takes the address the route to the peer uses).
func (m *Model) IPsecLocalAddr(t *Tunnel) (netip.Addr, bool) {
	switch t.IPsec.Local {
	case "vip":
		if m.Ha != nil && m.Ha.VipWan != nil {
			return m.Ha.VipWan.Addr, true
		}
	default: // node, wan: the WAN's address (on a shared-WAN pair the shared address)
		if m.Wan != nil && m.Wan.Addr != nil {
			return m.Wan.Addr.Addr, true
		}
	}
	return netip.Addr{}, false
}

// resolveIPsec adds the IPsec tunnels of the document to the namespaces: a tunnel joins the vpn namespace it names, or a namespace made for it (the shared one
// named `ipsec` when it names none, Q-VPN-4 a) with a transit /30 from the IPsec pool (Q-VPN-4 b).
func resolveIPsec(cfg dict, namespaces []*Namespace) []*Namespace {
	sec := sub(cfg, "ipsec")
	pool := net4(IPsecNamespaceTransitPool, true)
	used := map[netip.Prefix]bool{}
	for _, ns := range namespaces {
		used[ns.Transit] = true
	}
	next := func() netip.Prefix {
		for a := pool.Addr(); pool.Contains(a); {
			p := netip.PrefixFrom(a, 30)
			if !used[p] {
				used[p] = true
				return p
			}
			for i := 0; i < 4; i++ {
				a = a.Next()
			}
		}
		panic("ipsec: no free /30 left in " + IPsecNamespaceTransitPool)
	}
	find := func(name string) *Namespace {
		for _, ns := range namespaces {
			if ns.Name == name {
				return ns
			}
		}
		return nil
	}
	known := map[string]bool{}
	for _, tv := range items(sec, "tunnels") {
		known[str(get(tv.(dict), "name"))] = true
	}
	for _, ns := range namespaces {
		for _, t := range ns.Tunnels {
			known[t.Name] = true
		}
	}
	for _, tv := range items(sec, "tunnels") {
		d := tv.(dict)
		name := str(get(d, "name"))
		nsName := str(getd(d, "namespace", validate.IPsecDefaultNamespace))
		ns := find(nsName)
		if ns == nil {
			ns = &Namespace{Name: nsName, Group: nsName, Transit: next(), Tunnels: []*Tunnel{}}
			namespaces = append(namespaces, ns)
		}
		spec := &IPsecSpec{
			Peer: str(get(d, "peer")), Local: str(getd(d, "local", "node")),
			LocalID: strOrEmpty(get(d, "local_id")), RemoteID: strOrEmpty(get(d, "remote_id")),
			WeakOverride: strOrEmpty(get(d, "weak_override")), IfID: validate.IPsecIfID(name),
			Initiate: truthy(getd(d, "initiate", true)), Unique: str(getd(d, "unique", "no")),
		}
		if a, err := netip.ParseAddr(spec.Peer); err == nil {
			spec.PeerAddr = a
		}
		auth := sub(d, "auth")
		spec.PSKFile, spec.Cert, spec.Key, spec.CA = strOrEmpty(get(auth, "psk_file")), strOrEmpty(get(auth, "cert")), strOrEmpty(get(auth, "key")), strOrEmpty(get(auth, "ca"))
		spec.IKE, spec.ESP = propList(get(d, "ike")), propList(get(d, "esp"))
		if len(spec.IKE) == 0 {
			spec.IKE = []string{IPsecDefaultIKE}
		}
		if len(spec.ESP) == 0 {
			spec.ESP = []string{IPsecDefaultESP}
		}
		for _, x := range items(d, "local_networks") {
			spec.LocalNets = append(spec.LocalNets, net4(x, true))
		}
		pol := emptyPolicy()
		if o := sub(d, "outbound"); o.Len() > 0 {
			pol.Default = str(getd(o, "default", "deny"))
			pol.Rules = resolveRules(items(o, "rules"), "to", known)
		}
		if in := sub(d, "inbound"); in.Len() > 0 {
			pol.InboundDefault = str(getd(in, "default", "deny"))
			pol.InboundRules = resolveRules(items(in, "rules"), "from", known)
		}
		peer := &Peer{Name: name, Prefixes: []netip.Prefix{}, Routing: "static", Tunnel: name, BgpSource: ns.HostIP()}
		for _, x := range items(d, "peer_networks") {
			n := net4(x, true)
			spec.PeerNets = append(spec.PeerNets, n)
			peer.Prefixes = append(peer.Prefixes, n)
		}
		ns.IPsec = append(ns.IPsec, &Tunnel{
			Name: name, Namespace: ns.Name, Group: ns.Group, ClientIsolation: true, Policy: pol, Peers: []*Peer{peer}, IPsec: spec,
		})
	}
	return namespaces
}

// propList reads a proposal or a list of proposals.
func propList(v any) []string {
	if s, ok := v.(string); ok {
		return []string{s}
	}
	return strList(v)
}
