// SPDX-License-Identifier: GPL-2.0-only

// Package addr is `dmzctl addr list | add | rm`: secondary and shared (VIP) addresses (spec 13.10, R-CLI-24).
//
//	dmzctl addr add wan 203.0.113.4/29                 extra address on the WAN link
//	dmzctl addr add lan 10.10.1.1/24                   extra LAN network (alias or routed)
//	HA:  dmzctl addr add lan 10.10.1.1/24 --vip 10.10.1.254/24   node address + shared gateway
//	     dmzctl addr add wan --vip 203.0.113.6/29                shared-only address (e.g. egress IP)
package addr

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(Spec()) }

// Spec is the `addr` command group.
func Spec() *cli.Spec {
	zone := &cli.Arg{Name: "zone", N: cli.One, Choices: []string{"wan", "lan"}}
	return &cli.Spec{
		Name: "addr", Root: cli.RootYes, Help: "list/add/remove secondary and shared addresses",
		Desc: "dmzctl addr: secondary and shared (VIP) addresses.\n\n" +
			"  dmzctl addr add wan 203.0.113.4/29                 extra address on the WAN link\n" +
			"  dmzctl addr add lan 10.10.1.1/24                   extra LAN network (alias or routed)\n" +
			"  HA:  dmzctl addr add lan 10.10.1.1/24 --vip 10.10.1.254/24   node address + shared gateway\n" +
			"       dmzctl addr add wan --vip 203.0.113.6/29                shared-only address (e.g. egress IP)\n",
		Subs: []*cli.Spec{
			{Name: "list", Help: "all addresses by zone", Root: cli.RootConfig, Run: runList},
			{Name: "add", Help: "add a secondary and/or shared address",
				Flags: append([]*cli.Flag{{Names: []string{"--vip"}, Dest: "vip", Kind: cli.String, Metavar: "CIDR", Help: "HA: the shared address that fails over"}}, cli.EditFlags()...),
				Args:  []*cli.Arg{zone, {Name: "cidr", N: cli.Optional, Help: "this node's address (omit for a shared-only address with --vip)"}},
				Run:   runAdd},
			{Name: "rm", Help: "remove a secondary or shared address",
				Flags: append([]*cli.Flag{{Names: []string{"--vip"}, Dest: "vip", Kind: cli.String, Metavar: "CIDR", Help: "also remove this paired shared address"}}, cli.EditFlags()...),
				Args:  []*cli.Arg{zone, {Name: "cidr", N: cli.One}},
				Run:   runRm},
		},
	}
}

// norm is the formula's _norm: an IPv4 address with a prefix, in `a.b.c.d/n` form.
func norm(v string) (string, error) {
	if strings.Contains(v, "/") {
		if ip, pfx, err := validate.ParseIface4(v); err == nil {
			return fmt.Sprintf("%s/%d", ip, pfx.Bits()), nil
		}
	}
	return "", cli.Errorf("'%s' is not an IPv4 address with prefix (e.g. 10.10.1.1/24)", v)
}

func netOf(s string) (netip.Prefix, bool) {
	_, p, err := validate.ParseIface4(s)
	return p, err == nil
}

type row struct{ zone, kind, addr, dev string }

func runList(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	rows := listRows(m)
	t := [][]string{{"ZONE", "KIND", "ADDRESS", "INTERFACE"}}
	for _, r := range rows {
		t = append(t, []string{r.zone, r.kind, r.addr, r.dev})
	}
	fmt.Fprint(c.Stdout, cli.Table(t))
	return 0
}

// listRows is R-CLI-24 `addr list`.
func listRows(m *model.Model) []row {
	var rows []row
	add := func(zone string, l *model.Link, wan bool) {
		switch {
		case l.Addr != nil:
			rows = append(rows, row{zone, "primary", l.Addr.String(), l.Name})
		case wan:
			rows = append(rows, row{zone, "primary", "dhcp", l.Name})
		}
		for _, s := range l.Secondary {
			rows = append(rows, row{zone, "secondary", s.String(), l.Name})
		}
	}
	add("wan", &m.Wan.Link, true)
	for _, l := range m.Lans {
		z := "lan"
		if len(m.Lans) != 1 {
			z = "lan " + l.Zone
		}
		add(z, &l.Link, false)
	}
	if m.Ha != nil {
		rows = append(rows, row{"ha", "primary", m.Ha.Link.Addr.String(), m.Ha.Link.Name})
		if m.Ha.VipWan != nil {
			rows = append(rows, row{"wan", "vip", m.Ha.VipWan.String(), "(shared)"})
		}
		rows = append(rows, row{"lan", "vip", m.Ha.VipLan.String(), "(shared)"})
		var wanNets []netip.Prefix
		if m.Wan.Addr != nil {
			wanNets = append(wanNets, m.Wan.Addr.Net)
		}
		for _, s := range m.Wan.Secondary {
			wanNets = append(wanNets, s.Net)
		}
		for _, v := range m.Ha.VipSecondary {
			z := "lan"
			for _, n := range wanNets {
				if n == v.Net {
					z = "wan"
				}
			}
			rows = append(rows, row{z, "vip-secondary", v.String(), "(shared)"})
		}
	}
	return rows
}

func runAdd(c *cli.Ctx, a *cli.Args) int {
	zone := a.Str("zone")
	var node, vip string
	var err error
	if s := a.Str("cidr"); s != "" {
		if node, err = norm(s); err != nil {
			return c.Fail(err)
		}
	}
	if s := a.Str("vip"); s != "" {
		if vip, err = norm(s); err != nil {
			return c.Fail(err)
		}
	}
	if node == "" && vip == "" {
		return c.Failf("give an address, and/or --vip with HA")
	}
	summary := "added " + node
	switch {
	case node != "" && vip != "":
		summary = "added " + node + " and " + vip + " (shared)"
	case vip != "":
		summary = "added " + vip + " (shared)"
	}
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) { // R-CFG-60, Q-CFG-14: an address is a node key
		return summary, add(cfg, zone, node, vip)
	})
}

var errMapping = "%s: addr works on the mapping form of wan:/lan: only"

// zoneMap is the mapping addr edits: wan:, or lan: as a mapping or a list of one zone (R-CLI-106); nil when absent. A lan: of several zones is
// refused with their names (an address per zone is an edit of that zone).
func zoneMap(cfg *config.Map, zone string) (*config.Map, error) {
	zv, ok := cfg.Get(zone)
	if !ok || zv == nil {
		return nil, nil
	}
	if zm, isMap := zv.(*config.Map); isMap {
		return zm, nil
	}
	if zone == "lan" {
		if l, isList := zv.([]any); isList && len(l) > 1 {
			_, err := ctlnet.LanZone(cfg, "", false)
			return nil, cli.Errorf("%v; addr edits a one-zone lan: only, so edit that zone's secondary list with dmzctl edit", err)
		}
		return ctlnet.LanZone(cfg, "", false)
	}
	return nil, cli.Errorf(errMapping, zone)
}

// add is R-CLI-24 `addr add` on a deep copy of the config.
func add(cfg *config.Map, zone, node, vip string) error {
	ha := ctlnet.MapAt(cfg, "ha")
	haOn := false
	if ha != nil {
		v, _ := ha.Get("enabled")
		haOn = validate.Truthy(v)
	}
	if vip != "" && !haOn {
		return cli.Errorf("--vip needs HA enabled (ha.enabled: true)")
	}
	zm, err := zoneMap(cfg, zone)
	if err != nil {
		return err
	}
	if node != "" && haOn && vip == "" && zm != nil {
		// an extra network (different subnet than the primary) needs a shared gateway address
		pv, _ := zm.Get("address")
		if prim, ok := pv.(string); ok && prim != "" && prim != "dhcp" {
			pn, ok1 := netOf(prim)
			nn, _ := netOf(node)
			if ok1 && nn != pn {
				return cli.Errorf("HA is enabled: the extra network %s needs a shared address; add --vip <address>/<prefix> (the clients' gateway)", nn)
			}
		}
	}
	if node != "" {
		if zm == nil {
			zm = config.NewMap()
			cfg.Set(zone, zm)
		}
		sv, _ := zm.Get("secondary")
		sec, _ := sv.([]any)
		for _, e := range sec {
			if e == node {
				return cli.Errorf("%s is already a %s secondary address", node, zone)
			}
		}
		zm.Set("secondary", append(sec, node))
	}
	if vip != "" {
		if ha == nil {
			ha = config.NewMap()
			cfg.Set("ha", ha)
		}
		vm := ctlnet.MapAt(ha, "vip")
		if vm == nil {
			vm = config.NewMap()
			ha.Set("vip", vm)
		}
		sv, _ := vm.Get("secondary")
		vs, _ := sv.([]any)
		for _, e := range vs {
			if e == vip {
				return cli.Errorf("%s is already a shared address", vip)
			}
		}
		vm.Set("secondary", append(vs, vip))
	}
	return nil
}

func runRm(c *cli.Ctx, a *cli.Args) int {
	zone := a.Str("zone")
	target, err := norm(a.Str("cidr"))
	if err != nil {
		return c.Fail(err)
	}
	var vip string
	if s := a.Str("vip"); s != "" {
		if vip, err = norm(s); err != nil {
			return c.Fail(err)
		}
	}
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) { // R-CFG-60, Q-CFG-14: an address is a node key
		return "removed " + target, rm(cfg, zone, target, vip)
	})
}

func strList(m *config.Map, key string) []string {
	if m == nil {
		return nil
	}
	v, _ := m.Get(key)
	l, _ := v.([]any)
	var out []string
	for _, e := range l {
		out = append(out, ctlnet.Str(e))
	}
	return out
}

func toAny(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

func remove(l []string, s string) ([]string, bool) {
	for i, e := range l {
		if e == s {
			return append(append([]string{}, l[:i]...), l[i+1:]...), true
		}
	}
	return l, false
}

func contains(l []string, s string) bool { _, ok := remove(l, s); return ok }

// rm is R-CLI-24 `addr rm` on a deep copy of the config.
func rm(cfg *config.Map, zone, target, vip string) error {
	zm, err := zoneMap(cfg, zone)
	if err != nil {
		return err
	}
	ha := ctlnet.MapAt(cfg, "ha")
	vm := ctlnet.MapAt(ha, "vip")
	sec, vs := strList(zm, "secondary"), strList(vm, "secondary")
	vsBefore := append([]string{}, vs...)
	var found bool
	if sec, found = remove(sec, target); !found {
		if vs, found = remove(vs, target); !found {
			return cli.Errorf("%s is not a %s secondary or shared address (see `dmzctl addr list`)", target, zone)
		}
	}
	if vip == "" && !contains(vsBefore, target) {
		// a shared address whose network only existed because of this one would be orphaned
		var nets []netip.Prefix
		for _, z := range []string{"wan", "lan"} {
			d, _ := zoneMap(cfg, z)
			if d == nil {
				continue
			}
			if av, _ := d.Get("address"); av != nil && av != "dhcp" {
				if n, ok := netOf(ctlnet.Str(av)); ok {
					nets = append(nets, n)
				}
			}
			l := strList(d, "secondary")
			if z == zone {
				l = sec
			}
			for _, s := range l {
				if n, ok := netOf(s); ok {
					nets = append(nets, n)
				}
			}
		}
		for _, v := range vs {
			vn, ok := netOf(v)
			if !ok {
				continue
			}
			in := false
			for _, n := range nets {
				in = in || n == vn
			}
			if !in {
				return cli.Errorf("removing %s leaves the shared address %s without a network; remove both: dmzctl addr rm %s %s --vip %s", target, v, zone, target, v)
			}
		}
	}
	if vip != "" {
		var ok bool
		if vs, ok = remove(vs, vip); !ok {
			return cli.Errorf("%s is not a shared address", vip)
		}
	}
	if zm != nil {
		if len(sec) == 0 {
			ctlnet.Pop(cfg, zone, "secondary")
		} else {
			zm.Set("secondary", toAny(sec))
		}
	}
	if vm != nil && len(vs) > 0 {
		vm.Set("secondary", toAny(vs))
	}
	if ha != nil && len(vs) == 0 {
		ctlnet.Pop(cfg, "ha", "vip", "secondary")
	}
	return nil
}
