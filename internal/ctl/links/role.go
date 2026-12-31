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

// R-CLI-124 (Q-CLI-28; owner, 2026-12-29: "yes, add the role command"; Q-CFG-18, owner 2026-12-30): `dmzctl links role LINK ROLE [--address ...]` puts a
// role on a link of node.yml, with its address only when given ("We should be able to create the links, assign the roles to interfaces, and only
// selectively add specific addresses"). The HA role writes the node's own side only (role, link, address, peer): the VIPs, vrid and secrets are the
// pair's, in dmzd.yml's ha_shared (R-CFG-66). node.yml is written at once; the networkd files wait until node.yml and dmzd.yml are whole (missing).

func runRole(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	link, role, addr := a.Str("link"), a.Str("role"), a.Str("address")
	gw, dhcp, peer, as := a.Str("gateway"), a.Bool("dhcp"), a.Str("peer"), a.Str("as")
	switch role {
	case "wan", "lan", "interface", "ha":
	default:
		return c.Failf("role %q: one of wan, lan, interface, ha", role)
	}
	var pfx netip.Prefix
	if addr != "" {
		p, err := netip.ParsePrefix(addr)
		if err != nil {
			return c.Failf("--address %q: the address with its prefix (192.168.10.1/24)", addr)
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
	if role != "wan" && (gw != "" || dhcp || dns != nil) {
		return c.Failf("--gateway, --dhcp and --dns are for the WAN: the default route is the WAN's")
	}
	if role != "ha" && (peer != "" || as != "") {
		return c.Failf("--peer and --as are for the HA link")
	}
	if role == "wan" && dhcp && (addr != "" || gw != "") {
		return c.Failf("--dhcp leases the address and the gateway: give neither --address nor --gateway with it")
	}
	if as != "" && as != "primary" && as != "secondary" {
		return c.Failf("--as %q: primary or secondary", as)
	}
	var peerIP netip.Addr
	if peer != "" {
		ip, err := netip.ParseAddr(peer)
		if err != nil {
			return c.Failf("--peer %q is not an address", peer)
		}
		peerIP = ip
	}
	return e.edit(a, func(node *config.Map) ([]string, error) {
		if findLink(node, link) == nil {
			return nil, cli.Errorf("node.yml has no link %q (`dmzctl links` lists them; `dmzctl links add vlan ...` adds one)", link)
		}
		var said []string
		// both files carry it, equal (R-CFG-58): dmzd.yml's when there is one, else the newest (node.yml written here is in the newest layout,
		// R-CFG-68); a node.yml at 2 or later follows a dmzd.yml at a later schema (one copied from the other node after its migration)
		var mainSchema int64
		if m, err := e.loadMain(); err == nil {
			mainSchema, _ = get(m, "schema_version").(int64)
		}
		switch nv, _ := get(node, "schema_version").(int64); {
		case get(node, "schema_version") == nil && mainSchema != 0:
			node.Set("schema_version", mainSchema)
		case get(node, "schema_version") == nil:
			node.Set("schema_version", int64(config.SchemaLatest))
		case nv >= 2 && mainSchema > nv && mainSchema <= config.SchemaLatest:
			node.Set("schema_version", mainSchema)
			said = append(said, fmt.Sprintf("schema_version %d, as dmzd.yml (R-CFG-68)", mainSchema))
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
			if m := roleMap(node, k); m != nil && holds(m, link) {
				return nil, cli.Errorf("%s is the %s link already: one link, one role", link, k)
			}
		}
		for _, x := range anyList(get(node, "interfaces")) {
			if m, ok := x.(*config.Map); ok && role != "interface" && holds(m, link) {
				return nil, cli.Errorf("%s is a plain interface already (interfaces:): one link, one role", link)
			}
		}
		addrText := func(p netip.Prefix) string {
			if p.IsValid() {
				return p.String()
			}
			return "no address yet"
		}
		switch role {
		case "wan":
			w := mapOr(get(node, "wan"))
			setLink(w, link)
			w.Set("mode", strOr(get(w, "mode"), "gateway"))
			switch {
			case dhcp:
				w.Set("address", "dhcp")
				w.Delete("gateway")
			case pfx.IsValid():
				w.Set("address", pfx.String())
			}
			if gw != "" {
				own := pfx
				if !own.IsValid() {
					own, _ = netip.ParsePrefix(str(get(w, "address")))
				}
				g, err := netip.ParseAddr(gw)
				if err != nil || !own.IsValid() || !own.Contains(g) {
					return nil, cli.Errorf("--gateway %q must be an address inside the WAN's network (give --address CIDR with it)", gw)
				}
				w.Set("gateway", g.String())
			}
			if dns != nil {
				w.Set("dns", dns)
			}
			node.Set("wan", w)
			switch a := str(get(w, "address")); {
			case a == "dhcp":
				return append(said, fmt.Sprintf("the WAN is %s, its address leased by DHCP", link)), nil
			case a == "":
				return append(said, fmt.Sprintf("the WAN is %s: no address yet", link)), nil
			default:
				return append(said, fmt.Sprintf("the WAN is %s: %s, gateway %s", link, a, strOr(get(w, "gateway"), "not set yet"))), nil
			}
		case "lan":
			if _, multi := get(node, "lan").([]any); multi {
				return nil, cli.Errorf("this node.yml has several LAN zones (lan: is a list): `dmzctl iface add` and `dmzctl change zone` change those")
			}
			l := mapOr(get(node, "lan"))
			setLink(l, link)
			if pfx.IsValid() {
				l.Set("address", pfx.String())
			}
			if get(l, "dhcp") == nil {
				d := config.NewMap()
				d.Set("enabled", false) // no DHCP server until one is configured (`dmzctl dhcp`): the box does not hand out leases by surprise
				l.Set("dhcp", d)
			}
			node.Set("lan", l)
			cur, _ := netip.ParsePrefix(str(get(l, "address")))
			return append(said, fmt.Sprintf("the LAN is %s: %s (no DHCP server; dmzd.yml's dhcp settings or `dmzctl dhcp` add one)", link, addrText(cur))), nil
		case "ha":
			h := mapOr(get(node, "ha"))
			if as == "" && str(get(h, "role")) == "" {
				return nil, cli.Errorf("--as primary|secondary: which node of the pair this box is")
			}
			h.Set("enabled", true)
			if as != "" {
				h.Set("role", as)
			}
			i := mapOr(get(h, "interface"))
			setLink(i, link)
			if pfx.IsValid() {
				i.Set("address", pfx.String())
			}
			h.Set("interface", i)
			own, _ := netip.ParsePrefix(str(get(i, "address")))
			if peerIP.IsValid() {
				if own.IsValid() && (!own.Contains(peerIP) || own.Addr() == peerIP) {
					return nil, cli.Errorf("--peer %s must be the other node's address inside %s", peerIP, own.Masked())
				}
				h.Set("peer", peerIP.String())
			}
			node.Set("ha", h)
			return append(said, fmt.Sprintf("the HA link is %s: %s, peer %s, this node the %s (the VIPs, vrid and secrets are the pair's, in dmzd.yml's ha_shared)",
				link, addrText(own), strOr(get(h, "peer"), "not set yet"), str(get(h, "role")))), nil
		default:
			var out []any
			done := false
			for _, x := range anyList(get(node, "interfaces")) {
				if m, ok := x.(*config.Map); ok && holds(m, link) {
					if pfx.IsValid() {
						m.Set("addresses", []any{pfx.String()})
					}
					done = true
				}
				out = append(out, x)
			}
			if !done {
				m := config.NewMap()
				m.Set("link", link)
				if pfx.IsValid() {
					m.Set("addresses", []any{pfx.String()})
				}
				out = append(out, m)
			}
			node.Set("interfaces", out)
			return append(said, fmt.Sprintf("%s is a plain interface: %s (nothing is admitted on it, R-FW-51)", link, addrText(pfx))), nil
		}
	})
}

// roleMap is the mapping that names the link of a role: wan and lan themselves, ha its interface.
func roleMap(node *config.Map, k string) *config.Map {
	m, ok := get(node, k).(*config.Map)
	if !ok {
		return nil
	}
	if k == "ha" {
		i, _ := get(m, "interface").(*config.Map)
		return i
	}
	return m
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

// missing is what node.yml (with dmzd.yml) still lacks before it is checked and rendered whole (R-CLI-124): wan and lan, each role's address, the HA
// link's peer, and the pair's shared addresses (dmzd.yml's ha_shared, R-CFG-66). Nothing when node.yml has no role (links only).
func (e *env) missing(node *config.Map) []string {
	roles := false
	for _, k := range roleKeys {
		roles = roles || get(node, k) != nil
	}
	if !roles {
		return nil
	}
	var miss []string
	for _, k := range []string{"wan", "lan"} {
		m, isMap := get(node, k).(*config.Map)
		switch {
		case get(node, k) == nil:
			miss = append(miss, k)
		case isMap && str(get(m, "address")) == "" && str(get(m, "network")) == "":
			miss = append(miss, k+".address")
		}
	}
	for _, x := range anyList(get(node, "interfaces")) {
		if m, ok := x.(*config.Map); ok && get(m, "addresses") == nil && get(m, "address") == nil {
			miss = append(miss, "interface "+strOr(get(m, "link"), str(get(m, "name")))+" address")
		}
	}
	if h, ok := get(node, "ha").(*config.Map); ok && get(h, "enabled") != false {
		if i := roleMap(node, "ha"); i == nil || str(get(i, "address")) == "" {
			miss = append(miss, "ha.address")
		}
		if get(h, "peer") == nil {
			miss = append(miss, "ha.peer")
		}
		if get(h, "vip") == nil && get(h, "slices") == nil {
			m, _ := e.loadMain()
			if m == nil || get(m, config.HASharedKey) == nil {
				miss = append(miss, "ha_shared")
			}
		}
	}
	return miss
}

func missingText(miss []string) string {
	var what, cmds []string
	for _, m := range miss {
		w := map[string]string{"wan.address": "wan address", "lan.address": "lan address", "ha.address": "HA link address", "ha.peer": "HA peer",
			"ha_shared": "shared HA addresses (dmzd.yml's ha_shared)"}[m]
		if w == "" {
			w = m
		}
		what = append(what, "no "+w)
		cmd := map[string]string{
			"wan":         "dmzctl links role <LINK> wan --address CIDR --gateway IP   (or --dhcp)",
			"lan":         "dmzctl links role <LINK> lan --address CIDR",
			"wan.address": "dmzctl links role <LINK> wan --address CIDR --gateway IP   (or --dhcp)",
			"lan.address": "dmzctl links role <LINK> lan --address CIDR",
			"ha.address":  "dmzctl links role <LINK> ha --address CIDR",
			"ha.peer":     "dmzctl links role <LINK> ha --peer IP",
			"ha_shared":   "copy dmzd.yml from the other node: its ha_shared holds the VIPs, vrid and secret files (`dmzctl migrate split` there first, if its VIPs are still in its node.yml)",
		}[m]
		if cmd == "" && strings.HasPrefix(m, "interface ") {
			cmd = "dmzctl links role " + strings.TrimSuffix(strings.TrimPrefix(m, "interface "), " address") + " interface --address CIDR"
		}
		cmds = append(cmds, cmd)
	}
	return fmt.Sprintf("node.yml has %s yet: the networkd files are written once it is whole:\n  %s", strings.Join(what, " and "), strings.Join(cmds, "\n  "))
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
