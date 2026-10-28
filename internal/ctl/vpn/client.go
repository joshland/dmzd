// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnexplain"
)

func clientOrDie(c *cli.Ctx, m *model.Model, name string) (*model.Tunnel, *model.Peer, int) {
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if !p.Site() && p.Name == name {
				return t, p, 0
			}
		}
	}
	return nil, nil, c.Failf("no client named '%s' (see `dmzctl vpn client list`)", name)
}

func ipText(p *model.Peer) string {
	if p.IP == nil {
		return ""
	}
	return p.IP.String()
}

// R-CLI-32 `vpn client list`.
func runClientList(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		rows := [][]string{{"CLIENT", "TUNNEL", "IP", "FINGERPRINT", "ACCESS", "POLICY"}}
		for _, t := range m.Tunnels() {
			for _, p := range t.Peers {
				if p.Site() {
					continue
				}
				acc, pol := "", "tunnel"
				if vpnexplain.Marker(t, p) {
					acc = "[INTERNET]"
				}
				if p.Policy != nil {
					pol = "own"
				}
				rows = append(rows, []string{p.Name, t.Name, ipText(p), fp(p.PublicKey), acc, pol})
			}
		}
		if len(rows) == 1 {
			c.Println("no clients")
			return 0
		}
		c.Printf("%s", cli.Table(rows))
		return 0
	})
}

// R-CLI-32 `vpn client show`.
func runClientShow(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		t, p, rc := clientOrDie(c, m, a.Str("name"))
		if t == nil {
			return rc
		}
		pol := t.EffectivePolicy(p)
		kind := "inherited from tunnel"
		if p.Policy != nil {
			kind = "peer-specific"
		}
		c.Printf("client:      %s\ntunnel:      %s (namespace %s)\naddress:     %s\npublic key:  %s\nfingerprint: %s\npolicy:      %s\n",
			p.Name, t.Name, t.Namespace, ipText(p), p.PublicKey, fp(p.PublicKey), kind)
		c.Println(strings.Join(enrol.PolicySummary(m, pol), "\n"))
		c.Println("client routes: " + strings.Join(enrol.AllowedIPs(m, t, pol), ", "))
		return 0
	})
}

// clientRef finds a client (a peer without remote_prefixes) in the raw config.
func clientRef(cfg *config.Map, name string) *pref {
	if f := findPeer(cfg, name); f != nil && !truthy(gget(f.p, "remote_prefixes")) {
		return f
	}
	return nil
}

// R-CLI-32, R-VPN-28 `vpn client rm`.
func runClientRm(c *cli.Ctx, a *cli.Args) int {
	name := a.Str("name")
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		f := clientRef(cfg, name)
		if f == nil {
			return "", cli.Errorf("no client named '%s'", name)
		}
		f.t.Set("peers", removeFrom(glist(gget(f.t, "peers")), f.p))
		return fmt.Sprintf("removed client '%s'", name), nil
	})
}

// R-CLI-32, R-VPN-28 `vpn client rotate`.
func runClientRotate(c *cli.Ctx, a *cli.Args) int {
	key, err := enrol.ValidateKey(a.Str("pubkey"), "--pubkey")
	if err != nil {
		return c.Fail(err)
	}
	name := a.Str("name")
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		f := clientRef(cfg, name)
		if f == nil {
			return "", cli.Errorf("no client named '%s'", name)
		}
		f.p.Set("public_key", key)
		return fmt.Sprintf("replaced the key of '%s' (new fingerprint %s)", name, fp(key)), nil
	})
}
