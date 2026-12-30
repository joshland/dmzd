// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
)

// setSpecs are `ifconfig set` and `ifconfig unset` (R-CLI-117, Q-NET-11 A): a device's addresses as a plain interface (R-NET-17).
func setSpecs() []*cli.Spec {
	return []*cli.Spec{
		{Name: "set", Root: cli.RootYes, Help: "give a device addresses as a plain interface (no role; the firewall drops its traffic until a rule names it)",
			Flags: append([]*cli.Flag{{Names: []string{"--route"}, Dest: "route", Kind: cli.Append, Metavar: "NET,VIA",
				Help: "a route on the interface (repeatable; replaces its routes)"}}, cli.EditFlags()...),
			Args: []*cli.Arg{{Name: "nic", N: cli.One, Help: "the device, as this box names it now (ens21)"},
				{Name: "cidr", N: cli.Plus, Help: "its addresses with a prefix (10.20.0.1/24, 2001:db8::1/64); they replace the ones it has"}},
			Run: runSet},
		{Name: "unset", Root: cli.RootYes, Help: "remove a plain interface's addresses (the device is free again)",
			Flags: cli.EditFlags(),
			Args:  []*cli.Arg{{Name: "nic", N: cli.One, Help: "the device, as this box names it now"}},
			Run:   runUnset},
	}
}

// roleCommand is what to use instead of `ifconfig set` for a device that holds a role (R-CLI-117).
func roleCommand(label string) string {
	switch {
	case label == "wan":
		return "dmzctl addr add wan CIDR"
	case label == "ha":
		return "the ha section (dmzctl edit node)"
	case strings.HasPrefix(label, "uplink"):
		return "the uplinks section (dmzctl edit node)"
	default:
		return "dmzctl addr add lan CIDR (or dmzctl change zone)"
	}
}

func runSet(c *cli.Ctx, a *cli.Args) int {
	dev := a.Str("nic")
	var addrs []any
	for _, s := range a.List("cidr") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !strings.Contains(s, "/") {
			return c.Failf("%s is not an address with a prefix (10.20.0.1/24 or 2001:db8::1/64)", s)
		}
		addrs = append(addrs, p.String())
	}
	var routes []any
	for _, s := range a.List("route") {
		to, via, ok := strings.Cut(s, ",")
		pt, err1 := netip.ParsePrefix(strings.TrimSpace(to))
		pv, err2 := netip.ParseAddr(strings.TrimSpace(via))
		if !ok || err1 != nil || err2 != nil {
			return c.Failf("--route %s: give NET,VIA (10.30.0.0/16,10.20.0.254)", s)
		}
		r := config.NewMap()
		r.Set("to", pt.Masked().String())
		r.Set("via", pv.String())
		routes = append(routes, r)
	}
	if managed, _ := managedFn(c); !managed {
		return c.Failf("dmzd does not manage this box's interfaces yet (Q-NET-11). Before the takeover node.yml's roles are set with dmzctl links (Q-CLI-28):\n"+
			"  dmzctl links role %s lan --address CIDR     (or wan --address CIDR --gateway IP, or interface --address CIDR)\n"+
			"then `dmzctl host takeover`; after it, ifconfig set changes the address", dev)
	}
	n, err := pickNIC(c, loadRoles(c, a), dev, "")
	if err != nil {
		return c.Fail(err)
	}
	for _, r := range loadRoles(c, a) {
		if r.mac() == n.mac && r.label != "interface" {
			return c.Failf("%s is the %s: %s", dev, r.label, roleCommand(r.label))
		}
	}
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) { // R-CFG-60: an interface is a node key
		list, _ := get(cfg, "interfaces").([]any)
		e := findInterface(list, n.mac)
		if e == nil {
			e = config.NewMap()
			e.Set("name", n.name)
			m := config.NewMap()
			m.Set("mac", n.mac)
			e.Set("match", m)
			list = append(list, e)
		}
		e.Set("addresses", addrs)
		if len(routes) > 0 {
			e.Set("routes", routes)
		} else {
			e.Delete("routes")
		}
		cfg.Set("interfaces", list)
		return fmt.Sprintf("%s: %s", n.name, joinAny(addrs)), nil
	})
}

func runUnset(c *cli.Ctx, a *cli.Args) int {
	dev := a.Str("nic")
	n, err := pickNIC(c, loadRoles(c, a), dev, "")
	if err != nil {
		return c.Fail(err)
	}
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) {
		list, _ := get(cfg, "interfaces").([]any)
		var keep []any
		found := false
		for _, x := range list {
			if m, ok := x.(*config.Map); ok && ifMAC(m) == n.mac {
				found = true
				continue
			}
			keep = append(keep, x)
		}
		if !found {
			return "", cli.Errorf("%s is no plain interface (dmzctl ifconfig shows its role)", dev)
		}
		if len(keep) == 0 {
			cfg.Delete("interfaces")
		} else {
			cfg.Set("interfaces", keep)
		}
		return n.name + ": addresses removed", nil
	})
}

func ifMAC(m *config.Map) string {
	mm := ctlnet.MapAt(m, "match")
	if mm == nil {
		return ""
	}
	return strings.ToLower(ctlnet.Str(get(mm, "mac")))
}

func findInterface(list []any, mac string) *config.Map {
	for _, x := range list {
		if m, ok := x.(*config.Map); ok && ifMAC(m) == mac {
			return m
		}
	}
	return nil
}

func joinAny(v []any) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = fmt.Sprint(x)
	}
	return strings.Join(s, " ")
}
