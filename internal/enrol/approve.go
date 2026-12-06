// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// The allocation pools and the first listen port (R-VPN-27).
var (
	TransitPool = netip.MustParsePrefix("10.99.255.0/24") // transit /30s, taken top down
	TunnelPool  = netip.MustParsePrefix("10.99.0.0/16")   // client tunnel /24s, bottom up
	SitePool    = netip.MustParsePrefix("172.31.0.0/16")  // site tunnel /30s, bottom up
)

// BasePort is the first WireGuard listen port (R-VPN-27).
const BasePort = 51820

// ------------------------------------------------------------- allocation ---

func mapOf(v any) *config.Map { m, _ := v.(*config.Map); return m }

func listOf(v any) []any { l, _ := v.([]any); return l }

func lookup(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}

// parseNetwork is ipaddress.ip_interface(v).network for an IPv4 value; anything it cannot read is skipped by the caller.
func parseNetwork(v any) (netip.Prefix, bool) {
	s := validate.Str(v)
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.Prefix{}, false
}

// UsedNetworks is every network configured anywhere in the raw document (R-VPN-27): wan and lan addresses (not `dhcp`) and their
// `secondary` entries, the HA interface address and VIPs, and every group's `transit`, every tunnel's `address` and `transit` and every
// peer's `remote_prefixes`. Unparsable values are skipped; only the mapping form of wan and lan is read.
func UsedNetworks(doc any) []netip.Prefix {
	cfg := mapOf(doc)
	var out []netip.Prefix
	add := func(v any) {
		if v == nil {
			return
		}
		if p, ok := parseNetwork(v); ok {
			out = append(out, p)
		}
	}
	for _, z := range []string{"wan", "lan"} {
		d := mapOf(lookup(cfg, z))
		if a := lookup(d, "address"); a != nil && a != "dhcp" {
			add(a)
		}
		for _, s := range listOf(lookup(d, "secondary")) {
			add(s)
		}
	}
	ha := mapOf(lookup(cfg, "ha"))
	if i := mapOf(lookup(ha, "interface")); i != nil {
		add(lookup(i, "address"))
	}
	vip := mapOf(lookup(ha, "vip"))
	add(lookup(vip, "wan"))
	add(lookup(vip, "lan"))
	for _, s := range listOf(lookup(vip, "secondary")) {
		add(s)
	}
	vpn := mapOf(lookup(cfg, "vpn"))
	if vpn != nil {
		for _, g := range vpn.Keys() {
			ns := mapOf(lookup(vpn, fmt.Sprint(g)))
			add(lookup(ns, "transit"))
			for _, tv := range listOf(lookup(ns, "tunnels")) {
				t := mapOf(tv)
				add(lookup(t, "address"))
				add(lookup(t, "transit"))
				for _, pv := range listOf(lookup(t, "peers")) {
					for _, r := range listOf(lookup(mapOf(pv), "remote_prefixes")) {
						add(r)
					}
				}
			}
		}
	}
	return out
}

// FreeSubnet is the first subnet of pool at the wanted prefix length (pool order, reversed when topDown) that overlaps no used network
// (R-VPN-27). none left: `no free /<prefix> left in <pool>; pass the subnet explicitly`.
func FreeSubnet(doc any, pool netip.Prefix, bits int, topDown bool) (netip.Prefix, error) {
	used := UsedNetworks(doc)
	n := 1 << (bits - pool.Bits())
	base := pool.Masked().Addr().As4()
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint32(1) << (32 - bits)
	for i := 0; i < n; i++ {
		k := i
		if topDown {
			k = n - 1 - i
		}
		a := start + uint32(k)*size
		c := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), bits)
		free := true
		for _, u := range used {
			if c.Overlaps(u) {
				free = false
				break
			}
		}
		if free {
			return c, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("no free /%d left in %s; pass the subnet explicitly", bits, pool)
}

// FreePort is the lowest port >= start that is no tunnel's listen_port (R-VPN-27).
func FreePort(doc any, start int64) int64 {
	used := map[int64]bool{}
	vpn := mapOf(lookup(mapOf(doc), "vpn"))
	if vpn != nil {
		for _, g := range vpn.Keys() {
			for _, tv := range listOf(lookup(mapOf(lookup(vpn, fmt.Sprint(g))), "tunnels")) {
				switch p := lookup(mapOf(tv), "listen_port").(type) {
				case int64:
					used[p] = true
				case int:
					used[int64(p)] = true
				}
			}
		}
	}
	p := start
	for used[p] {
		p++
	}
	return p
}

// AllocateIP is the first host of the tunnel subnet that is neither the tunnel's own address nor in used (R-VPN-27 "peer address").
// Hosts are as Python's hosts(): without the network and broadcast address, except in a /31 and a /32.
func AllocateIP(tunnel netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	net := tunnel.Masked()
	taken := map[netip.Addr]bool{tunnel.Addr(): true}
	for _, u := range used {
		taken[u] = true
	}
	first, last := net.Addr(), lastAddr(net)
	if net.Bits() < 31 {
		first, last = first.Next(), last.Prev()
	}
	for a := first; a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("tunnel subnet %s is full", net)
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	if host > 0 {
		v |= uint32(1)<<host - 1
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ------------------------------------------------------------ allowed ips ---

// AllowedIPs is what the client routes into the tunnel (R-ENR-9), de-duplicated in first-seen order: the tunnel subnet; for each permit rule
// of the effective policy in order lan, a CIDR or a tunnel's peer networks; under `default: allow` every LAN network and the networks of
// every other tunnel when neither is isolated; and 0.0.0.0/0 for any `permit internet` rule, port-restricted or not.
func AllowedIPs(m *model.Model, t *model.Tunnel, p *model.Policy) []string {
	out := []string{t.Addr.Net.Masked().String()}
	seen := map[string]bool{out[0]: true}
	add := func(n netip.Prefix) {
		s := n.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, r := range p.Rules {
		if r.Action != "permit" {
			continue
		}
		switch r.Kind {
		case "lan":
			for _, n := range m.LanNetworks() {
				add(n)
			}
		case "net":
			if n, ok := r.Value.(netip.Prefix); ok {
				add(n)
			}
		case "tunnel":
			if o := m.Tunnel(fmt.Sprint(r.Value)); o != nil {
				for _, n := range o.Networks() {
					add(n)
				}
			}
		}
	}
	if p.Default == "allow" {
		for _, n := range m.LanNetworks() {
			add(n)
		}
		for _, o := range m.Tunnels() {
			if o.Name != t.Name && !o.Isolated && !t.Isolated {
				for _, n := range o.Networks() {
					add(n)
				}
			}
		}
	}
	if p.HasInternet() {
		add(netip.MustParsePrefix("0.0.0.0/0"))
	}
	return out
}

// -------------------------------------------------------------- approval ---

// ApproveOpts are the options of `vpn request approve` that shape the approval (R-ENR-8). IP is "" or "auto" for allocation; Policy is ""
// or `default:allow` / `default:deny`.
type ApproveOpts struct {
	Tunnel   string
	IP       string
	Policy   string
	Internet bool
}

// Approval is the data of one approval: the peer to add and what the response needs (R-ENR-8 steps 1 to 4).
type Approval struct {
	Request    Request
	Tunnel     *model.Tunnel
	IP         netip.Addr
	PrefixBits int
	// Policy is the peer's own policy, nil when the peer inherits the tunnel's (a copy of the tunnel's, adjusted, when --policy or --internet
	// was given: a peer policy replaces the tunnel's, so it carries the rules too).
	Policy    *model.Policy
	Endpoint  string
	ServerKey string
}

// PeerPolicy is the peer policy of --policy and --internet (R-ENR-8 step 4); nil when neither is given. egress_ip is dropped when no
// `permit internet` rule remains.
func PeerPolicy(t *model.Tunnel, policy string, internet bool) (*model.Policy, error) {
	if policy == "" && !internet {
		return nil, nil
	}
	p := t.Policy
	p.Rules = append([]model.Rule{}, t.Policy.Rules...)
	p.InboundRules = append([]model.Rule{}, t.Policy.InboundRules...)
	if p.Default == "" {
		p.Default = "deny"
	}
	if policy != "" {
		switch policy {
		case "default:allow":
			p.Default = "allow"
		case "default:deny":
			p.Default = "deny"
		default:
			return nil, errors.New("--policy must be 'default:allow' or 'default:deny'")
		}
	}
	if internet && !p.HasInternet() {
		p.Rules = append(p.Rules, model.Rule{Action: "permit", Kind: "internet"})
	}
	if !p.HasInternet() {
		p.EgressIP = nil
	}
	return &p, nil
}

// ChooseTunnel is the tunnel of an approval (R-ENR-8 step 1): --tunnel, else the request's, else the only one of the config.
func ChooseTunnel(m *model.Model, r Request, flag string) (*model.Tunnel, error) {
	name := flag
	if name == "" {
		name = r.Tunnel
	}
	if name == "" {
		var names []string
		for _, t := range m.Tunnels() {
			names = append(names, t.Name)
		}
		if len(names) != 1 {
			list := strings.Join(names, ", ")
			if list == "" {
				list = "none defined"
			}
			return nil, fmt.Errorf("the request names no tunnel; use --tunnel (%s)", list)
		}
		name = names[0]
	}
	t := m.Tunnel(name)
	if t == nil {
		return nil, fmt.Errorf("unknown tunnel '%s'", name)
	}
	return t, nil
}

// PickAddress is the peer address of an approval (R-ENR-8 step 2): allocated for "" and "auto", else the explicit address, which must be IPv4,
// inside the tunnel subnet and unused.
func PickAddress(t *model.Tunnel, flag string) (netip.Addr, error) {
	var used []netip.Addr
	for _, p := range t.Peers {
		if p.IP != nil {
			used = append(used, *p.IP)
		}
	}
	tp := netip.PrefixFrom(t.Addr.Addr, t.Addr.Net.Bits())
	if flag == "" || flag == "auto" {
		return AllocateIP(tp, used)
	}
	ip, err := netip.ParseAddr(flag)
	if err != nil || !ip.Is4() {
		return netip.Addr{}, fmt.Errorf("--ip: '%s' is not an IPv4 address", flag)
	}
	if !t.Addr.Net.Contains(ip) {
		return netip.Addr{}, fmt.Errorf("--ip: %s is outside the tunnel subnet %s", ip, t.Addr.Net.Masked())
	}
	if ip == t.Addr.Addr {
		return netip.Addr{}, fmt.Errorf("--ip: %s is already in use", ip)
	}
	for _, u := range used {
		if u == ip {
			return netip.Addr{}, fmt.Errorf("--ip: %s is already in use", ip)
		}
	}
	return ip, nil
}

// Approve does steps 1 to 4 of R-ENR-8 in the order of the formula. serverKey reads the tunnel's /etc/dmz/wg/<t>/public.key (content
// stripped by this function) and returns the path with an error so that the message can name it.
func Approve(m *model.Model, r Request, o ApproveOpts, serverKey func(tunnel string) (key, path string, err error)) (*Approval, error) {
	t, err := ChooseTunnel(m, r, o.Tunnel)
	if err != nil {
		return nil, err
	}
	if err := CheckUnique(m, r); err != nil {
		return nil, err
	}
	ip, err := PickAddress(t, o.IP)
	if err != nil {
		return nil, err
	}
	if t.Endpoint == nil || *t.Endpoint == "" {
		return nil, fmt.Errorf("tunnel '%s' has no endpoint; set `endpoint: host:port` on it so clients know where to connect", t.Name)
	}
	key, path, err := serverKey(t.Name)
	if err != nil {
		return nil, fmt.Errorf("no server key at %s; run `dmzctl apply` first (the role creates it)", path)
	}
	pol, err := PeerPolicy(t, o.Policy, o.Internet)
	if err != nil {
		return nil, err
	}
	return &Approval{Request: r, Tunnel: t, IP: ip, PrefixBits: t.Addr.Net.Bits(), Policy: pol, Endpoint: *t.Endpoint, ServerKey: strings.TrimSpace(key)}, nil
}

// Peer is the peer to append to the tunnel's `peers` (R-ENR-8 step 5).
func (a *Approval) Peer() model.Peer {
	ip := a.IP
	return model.Peer{Name: a.Request.Name, IP: &ip, PublicKey: a.Request.PublicKey, Policy: a.Policy, Tunnel: a.Tunnel.Name}
}

// Response is the response of step 9: the tunnel's dns list, allowed (R-ENR-9) of the tunnel with the peer added, the psk when generated and
// the default keepalive.
func (a *Approval) Response(allowed []string, psk string) (Response, error) {
	var dns []string
	for _, d := range a.Tunnel.Dns {
		dns = append(dns, d.String())
	}
	return NewResponse(a.Request.Name, a.ServerKey, a.Endpoint, fmt.Sprintf("%s/%d", a.IP, a.PrefixBits), a.Tunnel.Name, dns, allowed, psk,
		DefaultKeepalive)
}

// KeyGen generates WireGuard keys (`wg genkey`, `wg pubkey`, `wg genpsk`); a test double replaces it.
type KeyGen interface {
	GenKey() (private string, err error)
	PubKey(private string) (string, error)
	GenPSK() (string, error)
}

// PolicySummary is the "effective access" text of the approval (R-ENR-8 step 6): one line per rule, the internet line, the inbound line.
func PolicySummary(m *model.Model, p *model.Policy) []string {
	lines := []string{"  default: " + p.Default}
	for i, r := range p.Rules {
		lines = append(lines, fmt.Sprintf("  %d. %s", i+1, r.Describe()))
	}
	if len(p.Rules) == 0 {
		lines = append(lines, "  (no rules)")
	}
	if p.HasInternet() {
		full := "restricted ports, routed fully through the tunnel"
		if p.InternetFull() {
			full = "FULL routing"
		}
		eg := "the WAN address"
		switch {
		case p.EgressIP != nil:
			eg = p.EgressIP.String()
		case m.NatSource() != nil:
			eg = m.NatSource().String()
		}
		// R-CLI-31: the access lines
		lines = append(lines, fmt.Sprintf("  INTERNET: yes, %s; masqueraded to %s", full, eg))
	} else {
		lines = append(lines, "  internet: no")
	}
	if len(p.InboundRules) > 0 || p.InboundDefault == "allow" {
		lines = append(lines, fmt.Sprintf("  inbound (LAN -> peer): default %s, %d rule(s)", p.InboundDefault, len(p.InboundRules)))
	}
	return lines
}
