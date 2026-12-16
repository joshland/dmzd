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

// newTunnel is enrol.NewTunnel with its refusal as the CLI's error (R-CLI-32, R-VPN-29).
func newTunnel(cfg *config.Map, name string, port int, address, endpoint string, pool netip.Prefix, bits int) (*config.Map, error) {
	t, err := enrol.NewTunnel(cfg, name, port, address, endpoint, pool, bits)
	if err != nil {
		return nil, cli.Errorf("%v", err)
	}
	return t, nil
}

func freeTransit(cfg *config.Map) (string, error) {
	tr, err := enrol.FreeTransit(cfg)
	if err != nil {
		return "", cli.Errorf("%v", err)
	}
	return tr, nil
}

// R-CLI-32, R-VPN-29 `vpn site add`.
func runSiteAdd(c *cli.Ctx, a *cli.Args) int {
	name := a.Str("name")
	prefixes := splitCSV(a.Str("remote"))
	if err := enrol.CheckSiteNetworks(prefixes); err != nil {
		return c.Failf("%v", err)
	}
	if a.Bool("bird") && a.Int("asn") == 0 {
		return c.Failf("--bird needs --asn (the remote AS number)")
	}
	if a.Str("tunnel") != "" && (a.Str("ns") != "" || a.Bool("isolate")) {
		return c.Failf("--tunnel adds a peer to an existing tunnel; it cannot be combined with --ns/--isolate")
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		_, err := enrol.AddSite(cfg, enrol.SiteSpec{Name: name, PublicKey: a.Str("pubkey"), Endpoint: a.Str("endpoint"), Remote: prefixes,
			Tunnel: a.Str("tunnel"), NS: a.Str("ns"), Isolate: a.Bool("isolate"), Bird: a.Bool("bird"), ASN: int64(a.Int("asn")),
			IP: a.Str("ip"), Address: a.Str("address"), Port: a.Int("port")})
		if err != nil {
			return "", cli.Errorf("%v", err)
		}
		return fmt.Sprintf("added site '%s'", name), nil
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

// remoteSnippet is what the other end of a site tunnel must configure (R-CLI-33, R-VPN-30).
func remoteSnippet(c *cli.Ctx, m *model.Model, t *model.Tunnel, p *model.Peer) string {
	ourPub, err := readFirstLine(wgKeyPath(c, t.Name, "public.key"))
	if err != nil {
		ourPub = "<run `dmzctl apply` first, then `dmzctl vpn key show-public " + t.Name + "`>"
	}
	return enrol.SiteRemote(m, t, p, ourPub)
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
