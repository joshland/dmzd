// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// A WireGuard site (R-VPN-29, R-VPN-30): what `dmzctl vpn site add` and `site show --remote` do, shared with the web page's POST /v1/vpn/site (R-API-32). The
// errors are the CLI's texts; the CLI prints them as they are.

// SiteSpec is a new site. Tunnel adds the peer to an existing tunnel; otherwise the site gets a tunnel of its own in namespace NS (default s2s).
type SiteSpec struct {
	Name, PublicKey, Endpoint string
	Remote                    []string // the site's networks, already checked (CheckSiteNetworks)
	Tunnel, NS                string
	Isolate, Bird             bool
	ASN                       int64
	IP, Address               string
	Port                      int
	Policy                    *config.Map // the new tunnel's policy (R-CFG-27); nil: none (deny both ways). Not used with Tunnel.
}

func newMap(kv ...any) *config.Map {
	m := config.NewMap()
	for i := 0; i < len(kv); i += 2 {
		m.Set(kv[i], kv[i+1])
	}
	return m
}

func getKey(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}

func strKey(m *config.Map, k string) string {
	if v := getKey(m, k); v != nil {
		return validate.Str(v)
	}
	return ""
}

// IfaceOf parses an `a.b.c.d/n` (or bare address) value as Python's IPv4Interface does.
func IfaceOf(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p, true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.Prefix{}, false
}

// rawTunnels are the tunnels of a raw document's vpn section, each with its namespace.
func rawTunnels(cfg *config.Map) (out [][2]*config.Map) {
	vpn := mapOf(getKey(cfg, "vpn"))
	if vpn == nil {
		return nil
	}
	for _, g := range vpn.Keys() {
		ns := mapOf(getKey(vpn, fmt.Sprint(g)))
		for _, tv := range listOf(getKey(ns, "tunnels")) {
			if t := mapOf(tv); t != nil {
				out = append(out, [2]*config.Map{ns, t})
			}
		}
	}
	return out
}

func rawTunnel(cfg *config.Map, name string) *config.Map {
	for _, nt := range rawTunnels(cfg) {
		if getKey(nt[1], "name") == any(name) {
			return nt[1]
		}
	}
	return nil
}

func rawPeerExists(cfg *config.Map, name string) bool {
	for _, nt := range rawTunnels(cfg) {
		for _, pv := range listOf(getKey(nt[1], "peers")) {
			if getKey(mapOf(pv), "name") == any(name) {
				return true
			}
		}
	}
	return false
}

// usedIPs are the addresses of the peers of a raw tunnel.
func usedIPs(t *config.Map) []netip.Addr {
	var used []netip.Addr
	for _, pv := range listOf(getKey(t, "peers")) {
		if s := strKey(mapOf(pv), "ip"); s != "" {
			if a, err := netip.ParseAddr(s); err == nil {
				used = append(used, a)
			}
		}
	}
	return used
}

// NewTunnel is the tunnel of `vpn init --tunnel` and `vpn site add` (R-CLI-32, R-VPN-29): the address is the next free /bits of pool unless given, the port the
// next free one from BasePort unless given.
func NewTunnel(cfg *config.Map, name string, port int, address, endpoint string, pool netip.Prefix, bits int) (*config.Map, error) {
	if rawTunnel(cfg, name) != nil {
		return nil, fmt.Errorf("tunnel '%s' already exists", name)
	}
	var addr string
	if address != "" {
		p, ok := IfaceOf(address)
		if !ok {
			return nil, fmt.Errorf("--address: '%s' is not a CIDR", address)
		}
		addr = p.String()
	} else {
		net, err := FreeSubnet(cfg, pool, bits, false)
		if err != nil {
			return nil, err
		}
		addr = fmt.Sprintf("%s/%d", net.Addr().Next(), bits)
	}
	lp := int64(port)
	if port == 0 {
		lp = FreePort(cfg, BasePort)
	}
	t := newMap("name", name, "listen_port", lp, "address", addr)
	if endpoint != "" {
		t.Set("endpoint", endpoint)
	}
	return t, nil
}

// FreeTransit is the next free transit /30 (R-VPN-27).
func FreeTransit(cfg *config.Map) (string, error) {
	p, err := FreeSubnet(cfg, TransitPool, 30, true)
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// allocPeerIP is the next free host of a raw tunnel.
func allocPeerIP(t *config.Map) (string, error) {
	p, ok := IfaceOf(strKey(t, "address"))
	if !ok {
		return "", fmt.Errorf("tunnel '%s' has no valid address", strKey(t, "name"))
	}
	ip, err := AllocateIP(p, usedIPs(t))
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

// CheckSiteNetworks checks a site's networks (R-VPN-32: IPv4 or IPv6) and returns the first refusal in the CLI's words.
func CheckSiteNetworks(prefixes []string) error {
	if len(prefixes) == 0 {
		return fmt.Errorf("--remote needs at least one CIDR")
	}
	for _, p := range prefixes {
		var err error
		if strings.Contains(p, ":") {
			_, err = validate.ParseNetFam(p)
		} else {
			_, err = validate.ParseNet4(p, true)
		}
		if err != nil {
			return fmt.Errorf("--remote %s: %v", p, err)
		}
	}
	return nil
}

// AddSite puts a new site into the raw document (R-VPN-29) and returns the name of its tunnel.
func AddSite(cfg *config.Map, s SiteSpec) (string, error) {
	if rawPeerExists(cfg, s.Name) {
		return "", fmt.Errorf("a peer named '%s' already exists", s.Name)
	}
	rp := make([]any, len(s.Remote))
	for i, p := range s.Remote {
		rp[i] = p
	}
	peer := newMap("name", s.Name, "public_key", s.PublicKey, "endpoint", s.Endpoint, "remote_prefixes", rp)
	if s.Endpoint == "" {
		peer = newMap("name", s.Name, "public_key", s.PublicKey, "remote_prefixes", rp)
	}
	if s.Bird {
		peer.Set("routing", "bird")
		peer.Set("bgp_asn", s.ASN)
	}
	if s.Tunnel != "" {
		t := rawTunnel(cfg, s.Tunnel)
		if t == nil {
			return "", fmt.Errorf("unknown tunnel '%s'", s.Tunnel)
		}
		ip := s.IP
		if ip == "" {
			var err error
			if ip, err = allocPeerIP(t); err != nil {
				return "", err
			}
		}
		peer.Set("ip", ip)
		t.Set("peers", append(listOf(getKey(t, "peers")), peer))
		return s.Tunnel, nil
	}
	group := s.NS
	if group == "" {
		group = "s2s"
	}
	vpn := mapOf(getKey(cfg, "vpn"))
	if vpn == nil {
		vpn = config.NewMap()
		cfg.Set("vpn", vpn)
	}
	ns := mapOf(getKey(vpn, group))
	if ns == nil {
		ns = newMap("tunnels", []any{})
		vpn.Set(group, ns)
	}
	if !s.Isolate && !validate.Truthy(getKey(ns, "transit")) {
		tr, err := FreeTransit(cfg)
		if err != nil {
			return "", err
		}
		ns.Set("transit", tr)
	}
	t, err := NewTunnel(cfg, s.Name, s.Port, s.Address, "", SitePool, 30)
	if err != nil {
		return "", err
	}
	tp, _ := IfaceOf(strKey(t, "address"))
	ip := s.IP
	if ip == "" {
		v, err := AllocateIP(tp, nil)
		if err != nil {
			return "", err
		}
		ip = v.String()
	}
	peer.Set("ip", ip)
	t.Set("peers", []any{peer})
	if s.Policy != nil {
		t.Set("policy", s.Policy)
	}
	if s.Isolate {
		t.Set("isolate", true)
		tr, err := FreeTransit(cfg)
		if err != nil {
			return "", err
		}
		t.Set("transit", tr)
	}
	ns.Set("tunnels", append(listOf(getKey(ns, "tunnels")), t))
	return s.Name, nil
}

// OurWanAddress is the address the other end of a site reaches this firewall at: the VIP of a pair, else the WAN's.
func OurWanAddress(m *model.Model) string {
	switch {
	case m.Ha != nil && m.Ha.VipWan != nil:
		return m.Ha.VipWan.Addr.String()
	case m.Wan != nil && m.Wan.Addr != nil:
		return m.Wan.Addr.Addr.String()
	}
	return "<this firewall's WAN address>"
}

func peerIPText(p *model.Peer) string {
	if p.IP == nil {
		return ""
	}
	return p.IP.String()
}

// SiteRemote is what the other end of a site tunnel must configure (R-CLI-33, R-VPN-30). ourPub is the tunnel's public key, or the text to show in its place.
func SiteRemote(m *model.Model, t *model.Tunnel, p *model.Peer, ourPub string) string {
	var allowed []string
	for _, n := range m.LanNetworks() {
		allowed = append(allowed, n.String())
	}
	allowed = append(allowed, t.Addr.Addr.String()+"/32")
	bird := p.Routing == "bird"
	if bird {
		allowed = append(allowed, p.BgpSource.String()+"/32")
	}
	port := ""
	if p.Endpoint != nil && *p.Endpoint != "" {
		port = (*p.Endpoint)[strings.LastIndex(*p.Endpoint, ":")+1:]
	}
	L := []string{"# --- WireGuard on the remote side ---", "[Interface]", "PrivateKey = <the remote's private key>",
		fmt.Sprintf("Address = %s/%d", peerIPText(p), t.Addr.Net.Bits())}
	if port != "" {
		L = append(L, "ListenPort = "+port)
	}
	var lans, prefixes []string
	for _, n := range m.LanNetworks() {
		lans = append(lans, n.String())
	}
	for _, x := range p.Prefixes {
		prefixes = append(prefixes, x.String())
	}
	L = append(L, "", "[Peer]", "PublicKey = "+ourPub, fmt.Sprintf("Endpoint = %s:%d", OurWanAddress(m), t.ListenPort),
		"AllowedIPs = "+strings.Join(allowed, ", "), "PersistentKeepalive = 25", "",
		"# They announce/route these prefixes to us: "+strings.Join(prefixes, ", "),
		"# They should reach (policy permitting): "+strings.Join(lans, ", "))
	if bird {
		asn := "?"
		if m.Bird != nil && m.Bird.LocalASN != nil {
			asn = fmt.Sprint(*m.Bird.LocalASN)
		}
		bgp := int64(0)
		if p.BgpASN != nil {
			bgp = *p.BgpASN
		}
		L = append(L, "", "# --- BGP ---",
			fmt.Sprintf("# neighbor (on the remote): %s  remote AS %s", p.BgpSource, asn),
			fmt.Sprintf("# remote local address: %s   local AS %d   multihop 2", peerIPText(p), bgp),
			fmt.Sprintf("# this side: local %s as %s, neighbor %s as %d", p.BgpSource, asn, peerIPText(p), bgp),
			fmt.Sprintf("# the remote must route %s/32 into the tunnel (it is in AllowedIPs above)", p.BgpSource))
	}
	return strings.Join(L, "\n")
}
