// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func splitCSV(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// usedIPs are the addresses of the peers of a raw tunnel.
func usedIPs(t *config.Map) []netip.Addr {
	var used []netip.Addr
	for _, pv := range glist(gget(t, "peers")) {
		if s := gstr(gmap(pv), "ip"); s != "" {
			if a, err := netip.ParseAddr(s); err == nil {
				used = append(used, a)
			}
		}
	}
	return used
}

// newTunnel is the tunnel of `vpn init --tunnel` and `vpn site add` (R-CLI-32, R-VPN-29).
func newTunnel(cfg *config.Map, name string, port int, address, endpoint string, pool netip.Prefix, bits int) (*config.Map, error) {
	if findTunnel(cfg, name) != nil {
		return nil, cli.Errorf("tunnel '%s' already exists", name)
	}
	var addr string
	if address != "" {
		p, ok := ifaceOf(address)
		if !ok {
			return nil, cli.Errorf("--address: '%s' is not a CIDR", address)
		}
		addr = p.String()
	} else {
		net, err := enrol.FreeSubnet(cfg, pool, bits, false)
		if err != nil {
			return nil, cli.Errorf("%v", err)
		}
		addr = fmt.Sprintf("%s/%d", net.Addr().Next(), bits)
	}
	lp := int64(port)
	if port == 0 {
		lp = enrol.FreePort(cfg, enrol.BasePort)
	}
	t := newMap("name", name, "listen_port", lp, "address", addr)
	if endpoint != "" {
		t.Set("endpoint", endpoint)
	}
	return t, nil
}

func freeTransit(cfg *config.Map) (string, error) {
	p, err := enrol.FreeSubnet(cfg, enrol.TransitPool, 30, true)
	if err != nil {
		return "", cli.Errorf("%v", err)
	}
	return p.String(), nil
}

// allocPeerIP is the next free host of a raw tunnel.
func allocPeerIP(t *config.Map) (string, error) {
	p, ok := ifaceOf(gstr(t, "address"))
	if !ok {
		return "", cli.Errorf("tunnel '%s' has no valid address", gstr(t, "name"))
	}
	ip, err := enrol.AllocateIP(p, usedIPs(t))
	if err != nil {
		return "", cli.Errorf("%v", err)
	}
	return ip.String(), nil
}

// R-CLI-32, R-VPN-29 `vpn site add`.
func runSiteAdd(c *cli.Ctx, a *cli.Args) int {
	name := a.Str("name")
	prefixes := splitCSV(a.Str("remote"))
	if len(prefixes) == 0 {
		return c.Failf("--remote needs at least one CIDR")
	}
	for _, p := range prefixes {
		// R-VPN-32: an endpoint network is IPv4 or IPv6 (the IPv4 error text is unchanged)
		var err error
		if strings.Contains(p, ":") {
			_, err = validate.ParseNetFam(p)
		} else {
			_, err = validate.ParseNet4(p, true)
		}
		if err != nil {
			return c.Failf("--remote %s: %v", p, err)
		}
	}
	if a.Bool("bird") && a.Int("asn") == 0 {
		return c.Failf("--bird needs --asn (the remote AS number)")
	}
	if a.Str("tunnel") != "" && (a.Str("ns") != "" || a.Bool("isolate")) {
		return c.Failf("--tunnel adds a peer to an existing tunnel; it cannot be combined with --ns/--isolate")
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		if findPeer(cfg, name) != nil {
			return "", cli.Errorf("a peer named '%s' already exists", name)
		}
		rp := make([]any, len(prefixes))
		for i, p := range prefixes {
			rp[i] = p
		}
		peer := newMap("name", name, "public_key", a.Str("pubkey"), "endpoint", a.Str("endpoint"), "remote_prefixes", rp)
		if a.Bool("bird") {
			peer.Set("routing", "bird")
			peer.Set("bgp_asn", int64(a.Int("asn")))
		}
		summary := fmt.Sprintf("added site '%s'", name)
		ipOr := func(t *config.Map) (string, error) {
			if ip := a.Str("ip"); ip != "" {
				return ip, nil
			}
			return allocPeerIP(t)
		}
		if tn := a.Str("tunnel"); tn != "" {
			f := findTunnel(cfg, tn)
			if f == nil {
				return "", cli.Errorf("unknown tunnel '%s'", tn)
			}
			ip, err := ipOr(f.t)
			if err != nil {
				return "", err
			}
			peer.Set("ip", ip)
			f.t.Set("peers", append(glist(gget(f.t, "peers")), peer))
			return summary, nil
		}
		group := a.Str("ns")
		if group == "" {
			group = "s2s"
		}
		vpn := gmap(gget(cfg, "vpn"))
		if vpn == nil {
			vpn = config.NewMap()
			cfg.Set("vpn", vpn)
		}
		ns := gmap(gget(vpn, group))
		if ns == nil {
			ns = newMap("tunnels", []any{})
			vpn.Set(group, ns)
			if !a.Bool("isolate") {
				tr, err := freeTransit(cfg)
				if err != nil {
					return "", err
				}
				ns.Set("transit", tr)
			}
		} else if !a.Bool("isolate") && !truthy(gget(ns, "transit")) {
			tr, err := freeTransit(cfg)
			if err != nil {
				return "", err
			}
			ns.Set("transit", tr)
		}
		t, err := newTunnel(cfg, name, a.Int("port"), a.Str("address"), "", enrol.SitePool, 30)
		if err != nil {
			return "", err
		}
		tp, _ := ifaceOf(gstr(t, "address"))
		ip := a.Str("ip")
		if ip == "" {
			v, err := enrol.AllocateIP(tp, nil)
			if err != nil {
				return "", cli.Errorf("%v", err)
			}
			ip = v.String()
		}
		peer.Set("ip", ip)
		t.Set("peers", []any{peer})
		if a.Bool("isolate") {
			t.Set("isolate", true)
			tr, err := freeTransit(cfg)
			if err != nil {
				return "", err
			}
			t.Set("transit", tr)
		}
		ns.Set("tunnels", append(glist(gget(ns, "tunnels")), t))
		return summary, nil
	})
}

func siteOrDie(c *cli.Ctx, m *model.Model, name string) (*model.Tunnel, *model.Peer, int) {
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if p.Site() && p.Name == name {
				return t, p, 0
			}
		}
	}
	return nil, nil, c.Failf("no site named '%s' (see `dmzctl vpn site list`)", name)
}

func prefixList(p *model.Peer, sep string) string {
	var s []string
	for _, x := range p.Prefixes {
		s = append(s, x.String())
	}
	return strings.Join(s, sep)
}

// R-CLI-32 `vpn site list`.
func runSiteList(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		rows := [][]string{{"SITE", "TUNNEL", "NAMESPACE", "ENDPOINT", "PREFIXES", "ROUTING"}}
		for _, t := range m.Tunnels() {
			for _, p := range t.Peers {
				if !p.Site() {
					continue
				}
				ep := "-"
				if p.Endpoint != nil && *p.Endpoint != "" {
					ep = *p.Endpoint
				}
				rows = append(rows, []string{p.Name, t.Name, t.Namespace, ep, prefixList(p, ","), routingText(p, " ")})
			}
		}
		if len(rows) == 1 {
			c.Println("no sites")
			return 0
		}
		c.Printf("%s", cli.Table(rows))
		return 0
	})
}

func routingText(p *model.Peer, sep string) string {
	if p.Routing == "bird" && p.BgpASN != nil {
		return fmt.Sprintf("bird%sAS%d", sep, *p.BgpASN)
	}
	return p.Routing
}

func ourWanAddress(m *model.Model) string {
	switch {
	case m.Ha != nil && m.Ha.VipWan != nil:
		return m.Ha.VipWan.Addr.String()
	case m.Wan.Addr != nil:
		return m.Wan.Addr.Addr.String()
	}
	return "<this firewall's WAN address>"
}

// remoteSnippet is what the other end of a site tunnel must configure (R-CLI-33, R-VPN-30).
func remoteSnippet(c *cli.Ctx, m *model.Model, t *model.Tunnel, p *model.Peer) string {
	ourPub, err := readFirstLine(wgKeyPath(c, t.Name, "public.key"))
	if err != nil {
		ourPub = "<run `dmzctl apply` first, then `dmzctl vpn key show-public " + t.Name + "`>"
	}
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
		fmt.Sprintf("Address = %s/%d", ipText(p), t.Addr.Net.Bits())}
	if port != "" {
		L = append(L, "ListenPort = "+port)
	}
	var lans []string
	for _, n := range m.LanNetworks() {
		lans = append(lans, n.String())
	}
	L = append(L, "", "[Peer]", "PublicKey = "+ourPub, fmt.Sprintf("Endpoint = %s:%d", ourWanAddress(m), t.ListenPort),
		"AllowedIPs = "+strings.Join(allowed, ", "), "PersistentKeepalive = 25", "",
		"# They announce/route these prefixes to us: "+prefixList(p, ", "),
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
			fmt.Sprintf("# remote local address: %s   local AS %d   multihop 2", ipText(p), bgp),
			fmt.Sprintf("# this side: local %s as %s, neighbor %s as %d", p.BgpSource, asn, ipText(p), bgp),
			fmt.Sprintf("# the remote must route %s/32 into the tunnel (it is in AllowedIPs above)", p.BgpSource))
	}
	return strings.Join(L, "\n")
}

// R-CLI-32, R-CLI-33 `vpn site show`.
func runSiteShow(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		t, p, rc := siteOrDie(c, m, a.Str("name"))
		if t == nil {
			return rc
		}
		if a.Bool("remote") {
			c.Println(remoteSnippet(c, m, t, p))
			return 0
		}
		iso := ""
		if t.Isolated {
			iso = ", isolated"
		}
		ep := "-"
		if p.Endpoint != nil && *p.Endpoint != "" {
			ep = *p.Endpoint
		}
		routing := p.Routing
		if p.Routing == "bird" {
			bgp := int64(0)
			if p.BgpASN != nil {
				bgp = *p.BgpASN
			}
			routing += fmt.Sprintf(" (AS%d, source %s)", bgp, p.BgpSource)
		}
		c.Printf("site:        %s\ntunnel:      %s (namespace %s%s)\naddress:     %s\nendpoint:    %s\nprefixes:    %s\nrouting:     %s\npublic key:  %s\nfingerprint: %s\n",
			p.Name, t.Name, t.Namespace, iso, ipText(p), ep, prefixList(p, ", "), routing, p.PublicKey, fp(p.PublicKey))
		c.Println(strings.Join(enrol.PolicySummary(m, t.EffectivePolicy(p)), "\n"))
		return 0
	})
}

// R-CLI-32, R-VPN-29 `vpn site rm`.
func runSiteRm(c *cli.Ctx, a *cli.Args) int {
	name := a.Str("name")
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		f := findPeer(cfg, name)
		if f == nil || !truthy(gget(f.p, "remote_prefixes")) {
			return "", cli.Errorf("no site named '%s'", name)
		}
		peers := removeFrom(glist(gget(f.t, "peers")), f.p)
		f.t.Set("peers", peers)
		if len(peers) == 0 && gstr(f.t, "name") == name {
			f.ns.Set("tunnels", removeFrom(glist(gget(f.ns, "tunnels")), f.t))
		}
		vpn := gmap(gget(cfg, "vpn"))
		if len(glist(gget(f.ns, "tunnels"))) == 0 && !truthy(gget(f.ns, "transit")) {
			delKey(vpn, f.group)
		}
		if vpn.Len() == 0 {
			delKey(cfg, "vpn")
		}
		return fmt.Sprintf("removed site '%s'", name), nil
	})
}
