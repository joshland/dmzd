// SPDX-License-Identifier: GPL-2.0-only

package links

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-CLI-124 (Q-CLI-28; owner, 2026-12-29: "yes, add the role command"): `dmzctl links role LINK ROLE --address ...` puts a role and its address on a
// link of node.yml, so the admin sets node.yml's wan, lan and plain interfaces by command too. The HA role is not here: it needs the peer and the shared
// addresses (the migrator, `dmzctl ha add`).

func runRole(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	link, role, addr := a.Str("link"), a.Str("role"), a.Str("address")
	gw, dhcp := a.Str("gateway"), a.Bool("dhcp")
	var pfx netip.Prefix
	if !dhcp || role != "wan" {
		p, err := netip.ParsePrefix(addr)
		if addr == "" || err != nil {
			return c.Failf("--address CIDR is needed, the address with its prefix (192.168.10.1/24)%s", map[bool]string{true: "; a WAN may take --dhcp instead", false: ""}[role == "wan"])
		}
		pfx = p
	}
	var dns []any
	for _, d := range splitList(a.Str("dns")) {
		ip, err := netip.ParseAddr(d)
		if err != nil {
			return c.Failf("--dns %q is not an address", d)
		}
		dns = append(dns, ip.String())
	}
	switch role {
	case "wan", "lan", "interface":
	case "ha":
		return c.Failf("the HA role needs the peer and the shared addresses: it comes from `dmzctl migrate opnsense --ha-vlan` or `dmzctl ha add`, not from links role")
	default:
		return c.Failf("role %q: one of wan, lan, interface", role)
	}
	if role != "wan" && (gw != "" || dhcp) {
		return c.Failf("--gateway and --dhcp are for the WAN: the default route is the WAN's")
	}
	if role == "wan" && dhcp && (addr != "" || gw != "") {
		return c.Failf("--dhcp leases the address and the gateway: give neither --address nor --gateway with it")
	}
	if role == "wan" && !dhcp && gw == "" {
		return c.Failf("a static WAN needs --gateway IP (or --dhcp)")
	}
	if gw != "" {
		g, err := netip.ParseAddr(gw)
		if err != nil || !pfx.Contains(g) {
			return c.Failf("--gateway %q must be an address inside %s", gw, pfx.Masked())
		}
	}
	return e.edit(a, func(node *config.Map) ([]string, error) {
		if findLink(node, link) == nil {
			return nil, cli.Errorf("node.yml has no link %q (`dmzctl links` lists them; `dmzctl links add vlan ...` adds one)", link)
		}
		var said []string
		if get(node, "schema_version") == nil { // both files carry it, equal (R-CFG-58); dmzd.yml's when there is one
			v := any(int64(2))
			if m, err := e.loadMain(); err == nil && get(m, "schema_version") != nil {
				v = get(m, "schema_version")
			}
			node.Set("schema_version", v)
		}
		if get(node, "hostname") == nil { // a node.yml started by `links add` has none; the box's own name, asked of nobody
			h := e.hostname()
			node.Set("hostname", h)
			said = append(said, "hostname "+h+" (the box's name; dmzctl edit node changes it)")
		}
		for _, k := range []string{"wan", "lan", "ha"} {
			if k == role {
				continue
			}
			if m, ok := get(node, k).(*config.Map); ok && holds(m, link) {
				return nil, cli.Errorf("%s is the %s link already: one link, one role", link, k)
			}
		}
		for _, x := range anyList(get(node, "interfaces")) {
			if m, ok := x.(*config.Map); ok && role != "interface" && holds(m, link) {
				return nil, cli.Errorf("%s is a plain interface already (interfaces:): one link, one role", link)
			}
		}
		switch role {
		case "wan":
			w := mapOr(get(node, "wan"))
			setLink(w, link)
			w.Set("mode", strOr(get(w, "mode"), "gateway"))
			if dhcp {
				w.Set("address", "dhcp")
				w.Delete("gateway")
			} else {
				w.Set("address", pfx.String())
				w.Set("gateway", gw)
			}
			if dns != nil {
				w.Set("dns", dns)
			}
			node.Set("wan", w)
			if dhcp {
				return append(said, fmt.Sprintf("the WAN is %s, its address leased by DHCP", link)), nil
			}
			return append(said, fmt.Sprintf("the WAN is %s: %s, gateway %s", link, pfx, gw)), nil
		case "lan":
			if _, multi := get(node, "lan").([]any); multi {
				return nil, cli.Errorf("this node.yml has several LAN zones (lan: is a list): `dmzctl iface add` and `dmzctl change zone` change those")
			}
			l := mapOr(get(node, "lan"))
			setLink(l, link)
			l.Set("address", pfx.String())
			if get(l, "dhcp") == nil {
				d := config.NewMap()
				d.Set("enabled", false) // no DHCP server until one is configured (`dmzctl dhcp`): the box does not hand out leases by surprise
				l.Set("dhcp", d)
			}
			node.Set("lan", l)
			return append(said, fmt.Sprintf("the LAN is %s: %s (no DHCP server; dmzd.yml's dhcp settings or `dmzctl dhcp` add one)", link, pfx)), nil
		default:
			var out []any
			done := false
			for _, x := range anyList(get(node, "interfaces")) {
				if m, ok := x.(*config.Map); ok && holds(m, link) {
					m.Set("addresses", []any{pfx.String()})
					done = true
				}
				out = append(out, x)
			}
			if !done {
				m := config.NewMap()
				m.Set("link", link)
				m.Set("addresses", []any{pfx.String()})
				out = append(out, m)
			}
			node.Set("interfaces", out)
			return append(said, fmt.Sprintf("%s is a plain interface: %s (nothing is admitted on it, R-FW-51)", link, pfx)), nil
		}
	})
}

// holds: the role mapping sits on the link.
func holds(m *config.Map, link string) bool {
	return str(get(m, "link")) == link || str(get(m, "name")) == link && get(m, "match") == nil && get(m, "link") == nil
}

func mapOr(v any) *config.Map {
	if m, ok := v.(*config.Map); ok {
		return m
	}
	return config.NewMap()
}

func strOr(v any, def string) string {
	if s := str(v); s != "" {
		return s
	}
	return def
}

// setLink puts the role on a declared link: `link:` names it, and a match or name from before is dropped (a link names the device, R-VAL-59).
func setLink(m *config.Map, link string) {
	m.Delete("match")
	m.Delete("name")
	m.Set("link", link)
}

// missingRole is the role a node.yml with roles still lacks before it can be checked and rendered whole: wan and lan are both required.
func missingRole(node *config.Map) []string {
	roles := false
	for _, k := range roleKeys {
		roles = roles || get(node, k) != nil
	}
	if !roles {
		return nil
	}
	var miss []string
	for _, k := range []string{"wan", "lan"} {
		if get(node, k) == nil {
			miss = append(miss, k)
		}
	}
	return miss
}

func missingText(miss []string) string {
	var cmds []string
	for _, m := range miss {
		cmds = append(cmds, map[string]string{"wan": "dmzctl links role <LINK> wan --address CIDR --gateway IP   (or --dhcp)",
			"lan": "dmzctl links role <LINK> lan --address CIDR"}[m])
	}
	return fmt.Sprintf("node.yml has no %s yet: the networkd files are written once wan and lan are both set:\n  %s", strings.Join(miss, " and no "), strings.Join(cmds, "\n  "))
}

// hostname is the target's /etc/hostname (then the running system's name), lowercased and cut to what node.yml accepts (R-VAL-20); "dmzd" when nothing
// usable is left.
func (e *env) hostname() string {
	raw := ""
	if b, err := os.ReadFile(e.p("/etc/hostname")); err == nil {
		raw = string(b)
	} else if h, err := os.Hostname(); err == nil && e.live {
		raw = h
	}
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	h := strings.Trim(b.String(), "-.")
	if h == "" || len(h) > 63 {
		return "dmzd"
	}
	return h
}
