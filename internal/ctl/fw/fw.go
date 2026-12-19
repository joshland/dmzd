// SPDX-License-Identifier: GPL-2.0-only

// Package fw is `dmzctl fw`: the loaded ruleset, rule counters, WAN port forwards and pinned outbound addresses (spec 13.10, R-CLI-25).
package fw

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/fwedit"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(Spec()) }

// Spec is the `fw` command group.
func Spec() *cli.Spec {
	proto := func() *cli.Flag {
		return &cli.Flag{Names: []string{"--proto"}, Dest: "proto", Kind: cli.String, Choices: []string{"tcp", "udp"}, Required: true}
	}
	wanIP := func(help string) *cli.Flag {
		return &cli.Flag{Names: []string{"--wan-ip"}, Dest: "wan-ip", Kind: cli.String, Help: help}
	}
	edit := func(fl ...*cli.Flag) []*cli.Flag { return append(fl, cli.EditFlags()...) }
	return &cli.Spec{
		Name: "fw", Root: cli.RootYes, Help: "firewall: show, rules, counters, port forwards",
		Subs: []*cli.Spec{
			{Name: "show", Help: "print the loaded nftables ruleset (table inet dmz)",
				Flags: []*cli.Flag{{Names: []string{"--all"}, Dest: "all", Kind: cli.Bool, Help: "also the NAT table"}}, Run: runShow},
			rulesSpec(),
			{Name: "preset", Help: "the presets as rules", Subs: []*cli.Spec{
				{Name: "expand", Help: "replace a preset by the rules it stands for, after the existing rules (local_ports, lan_to_local's dns)",
					Flags: edit(&cli.Flag{Names: []string{"--zone"}, Dest: "zone", Kind: cli.String, Help: "only this LAN zone's part"}),
					Args:  []*cli.Arg{{Name: "key", N: cli.One, Help: "local_ports or lan_to_local"}},
					Run:   runPresetExpand},
			}},
			{Name: "counters", Help: "per-rule packet/byte counters, busiest first",
				Flags: []*cli.Flag{{Names: []string{"--nonzero"}, Dest: "nonzero", Kind: cli.Bool}, {Names: []string{"--chain"}, Dest: "chain", Kind: cli.String}},
				Run:   runCounters},
			{Name: "snat", Help: "pin a LAN host's outbound source address", Subs: []*cli.Spec{
				{Name: "list", Run: runSnatList, Root: cli.RootConfig},
				{Name: "add", Help: "LAN host/network -> fixed outbound WAN address",
					Flags: edit(&cli.Flag{Names: []string{"--from"}, Dest: "src", Kind: cli.String, Required: true, Help: "LAN host or network"},
						&cli.Flag{Names: []string{"--wan-ip"}, Dest: "wan-ip", Kind: cli.String, Required: true, Help: "a configured WAN address"}),
					Run: runSnatAdd},
				{Name: "rm", Help: "remove a pin",
					Flags: edit(&cli.Flag{Names: []string{"--from"}, Dest: "src", Kind: cli.String, Required: true}), Run: runSnatRm},
			}},
			{Name: "forward", Help: "WAN port forwards", Subs: []*cli.Spec{
				{Name: "list", Run: runForwardList, Root: cli.RootConfig},
				{Name: "add", Help: "forward WAN proto/port to a LAN host",
					Flags: edit(proto(), &cli.Flag{Names: []string{"--port"}, Dest: "port", Kind: cli.String, Required: true, Help: "WAN port"},
						&cli.Flag{Names: []string{"--to"}, Dest: "to", Kind: cli.String, Required: true, Help: "LAN host"},
						&cli.Flag{Names: []string{"--to-port"}, Dest: "to-port", Kind: cli.String, Help: "LAN port (default: same)"},
						wanIP("only for this WAN address (default: every WAN address)")),
					Run: runForwardAdd},
				{Name: "rm", Help: "remove a forward",
					Flags: edit(proto(), &cli.Flag{Names: []string{"--port"}, Dest: "port", Kind: cli.String, Required: true},
						wanIP("which address, when the same port is forwarded on several")),
					Run: runForwardRm},
			}},
		},
	}
}

// nft runs `nft <args>` and returns its stdout; a failure is the user error of R-CLI-25.
func nft(c *cli.Ctx, what string, args ...string) (string, error) {
	r := c.ExecRaw(0, apply.Cmd{Argv: append([]string{"nft"}, args...)})
	if r.Err != nil {
		var ee *cli.ExitError
		if !errors.As(r.Err, &ee) {
			return "", r.Err
		}
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = "need root?"
		}
		return "", cli.Errorf("nft %s failed: %s (%s may not be loaded)", strings.Join(args, " "), msg, what)
	}
	return r.Stdout, nil
}

func runShow(c *cli.Ctx, a *cli.Args) int {
	out, err := nft(c, "the ruleset", "list", "table", "inet", "dmz")
	if err != nil {
		return c.Fail(err)
	}
	c.Println(strings.TrimRight(out, " \t\r\n\f\v"))
	if a.Bool("all") {
		if r := c.ExecRaw(0, apply.Cmd{Argv: []string{"nft", "list", "table", "ip", "dmz_nat"}}); r.Err == nil {
			c.Println()
			c.Println(strings.TrimRight(r.Stdout, " \t\r\n\f\v"))
		}
	}
	return 0
}

func runCounters(c *cli.Ctx, a *cli.Args) int {
	out, err := nft(c, "the ruleset", "-j", "list", "table", "inet", "dmz")
	if err != nil {
		return c.Fail(err)
	}
	doc, err := parseJSON([]byte(out))
	if err != nil {
		return c.Failf("nft returned unreadable JSON")
	}
	rows := SortCounters(ParseCounters(doc))
	t := [][]string{{"CHAIN", "PACKETS", "BYTES", "RULE"}}
	for _, r := range rows {
		if a.Bool("nonzero") && r.Packets == 0 {
			continue
		}
		if a.Has("chain") && a.Str("chain") != "" && r.Chain != a.Str("chain") {
			continue
		}
		t = append(t, []string{r.Chain, strconv.FormatInt(r.Packets, 10), cli.HumanBytes(r.Bytes), r.Text})
	}
	fmt.Fprint(c.Stdout, cli.Table(t))
	return 0
}

// ---- port forwards

func port(v string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, cli.Errorf("bad port '%s'", v)
	}
	if n < 1 || n > 65535 {
		return 0, cli.Errorf("port %d out of range 1-65535", n)
	}
	return n, nil
}

func ip(v string) (string, error) {
	a, err := validate.ParseIP4(v)
	if err != nil {
		return "", cli.Errorf("bad IPv4 address '%s'", v)
	}
	return a.String(), nil
}

func where(wanIP string) string {
	if wanIP == "" {
		return ""
	}
	return " on " + wanIP
}

func wanIPArg(a *cli.Args) (string, error) {
	if s := a.Str("wan-ip"); s != "" {
		return ip(s)
	}
	return "", nil
}

func runForwardList(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if len(m.Firewall.PortForwards) == 0 {
		c.Println("no port forwards")
		return 0
	}
	t := [][]string{{"#", "PROTO", "WAN IP", "WAN PORT", "TO", "TO PORT"}}
	for i, f := range m.Firewall.PortForwards {
		w := "any"
		if f.WanIP != nil {
			w = f.WanIP.String()
		}
		t = append(t, []string{strconv.Itoa(i + 1), f.Proto, w, strconv.FormatInt(f.Port, 10), f.To.String(), strconv.FormatInt(f.ToPort, 10)})
	}
	fmt.Fprint(c.Stdout, cli.Table(t))
	return 0
}

// same is what makes two forwards the same one: proto, port and WAN address.
func same(f any, proto string, port int64, wanIP string) bool {
	m, ok := f.(*config.Map)
	if !ok {
		return false
	}
	return ctlnet.Str(get(m, "proto")) == proto && toInt(get(m, "port")) == port && sameWan(m, wanIP)
}

// sameWan is f.get("wan_ip") == wan_ip, where an absent key is None and the wanted none is "".
func sameWan(m *config.Map, wanIP string) bool {
	v, ok := m.Get("wan_ip")
	if !ok || v == nil {
		return wanIP == ""
	}
	s, isStr := v.(string)
	return isStr && s == wanIP && wanIP != ""
}

func get(m *config.Map, k string) any { v, _ := m.Get(k); return v }

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	}
	return -1
}

func runForwardAdd(c *cli.Ctx, a *cli.Args) int {
	proto := a.Str("proto")
	p, err := port(a.Str("port"))
	if err != nil {
		return c.Fail(err)
	}
	to, err := ip(a.Str("to"))
	if err != nil {
		return c.Fail(err)
	}
	toPort := p
	if s := a.Str("to-port"); a.Has("to-port") {
		if toPort, err = port(s); err != nil {
			return c.Fail(err)
		}
	}
	wanIP, err := wanIPArg(a)
	if err != nil {
		return c.Fail(err)
	}
	summary := fmt.Sprintf("forward %s/%d%s -> %s:%d", proto, p, where(wanIP), to, toPort)
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		fwm := ctlnet.MapAt(cfg, "firewall")
		if fwm == nil {
			fwm = config.NewMap()
			cfg.Set("firewall", fwm)
		}
		v, _ := fwm.Get("port_forwards")
		pfs, _ := v.([]any)
		for _, f := range pfs {
			if same(f, proto, p, wanIP) {
				fm, _ := f.(*config.Map)
				return "", cli.Errorf("%s/%d%s is already forwarded to %s", proto, p, where(wanIP), pyStr(get(fm, "to")))
			}
		}
		nf := config.NewMap()
		nf.Set("proto", proto)
		nf.Set("port", p)
		nf.Set("to", to)
		nf.Set("to_port", toPort)
		if wanIP != "" {
			nf.Set("wan_ip", wanIP)
		}
		fwm.Set("port_forwards", append(pfs, nf))
		return summary, nil
	})
}

func runForwardRm(c *cli.Ctx, a *cli.Args) int {
	proto := a.Str("proto")
	p, err := port(a.Str("port"))
	if err != nil {
		return c.Fail(err)
	}
	wanIP, err := wanIPArg(a)
	if err != nil {
		return c.Fail(err)
	}
	summary := fmt.Sprintf("removed forward %s/%d%s", proto, p, where(wanIP))
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		fwm := ctlnet.MapAt(cfg, "firewall")
		var v any
		if fwm != nil {
			v, _ = fwm.Get("port_forwards")
		}
		pfs, _ := v.([]any)
		var keep []any
		if wanIP != "" {
			for _, f := range pfs {
				if !same(f, proto, p, wanIP) {
					keep = append(keep, f)
				}
			}
		} else {
			hit := map[int]bool{}
			wans := map[string]bool{}
			for i, f := range pfs {
				m, ok := f.(*config.Map)
				if ok && ctlnet.Str(get(m, "proto")) == proto && toInt(get(m, "port")) == p {
					hit[i] = true
					wans[fmt.Sprintf("%v", get(m, "wan_ip"))] = true
				}
			}
			if len(wans) > 1 {
				return "", cli.Errorf("%s/%d is forwarded on several addresses; say which with --wan-ip", proto, p)
			}
			for i, f := range pfs {
				if !hit[i] {
					keep = append(keep, f)
				}
			}
		}
		if len(keep) == len(pfs) {
			return "", cli.Errorf("no forward for %s/%d%s", proto, p, where(wanIP))
		}
		if len(keep) > 0 {
			fwm.Set("port_forwards", keep)
		} else {
			ctlnet.Pop(cfg, "firewall", "port_forwards")
		}
		return summary, nil
	})
}

// ---- snat pins

// netOf is the formula's _net: a strict IPv4 host or network, in `a.b.c.d/n` form.
func netOf(v string) (string, error) {
	p, err := validate.ParseNet4(strings.TrimSpace(v), true)
	if err != nil {
		return "", cli.Errorf("bad address/network '%s': %v", v, err)
	}
	return p.String(), nil
}

func runSnatList(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if len(m.Firewall.Snat) == 0 {
		c.Println("no pinned outbound addresses (LAN hosts use the default NAT source)")
		return 0
	}
	t := [][]string{{"#", "LAN HOST/NETWORK", "OUTBOUND WAN IP"}}
	for i, p := range m.Firewall.Snat {
		t = append(t, []string{strconv.Itoa(i + 1), p.Src.String(), p.WanIP.String()})
	}
	fmt.Fprint(c.Stdout, cli.Table(t))
	return 0
}

// pinned reports whether an snat entry of the config is for src (an entry that does not parse is for nobody).
func pinned(e any, src string) bool {
	m, ok := e.(*config.Map)
	if !ok {
		return false
	}
	n, err := netOf(ctlnet.Str(get(m, "from")))
	return err == nil && n == src
}

func runSnatAdd(c *cli.Ctx, a *cli.Args) int {
	src, err := netOf(a.Str("src"))
	if err != nil {
		return c.Fail(err)
	}
	wanIP, err := ip(a.Str("wan-ip"))
	if err != nil {
		return c.Fail(err)
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		fwm := ctlnet.MapAt(cfg, "firewall")
		if fwm == nil {
			fwm = config.NewMap()
			cfg.Set("firewall", fwm)
		}
		v, _ := fwm.Get("snat")
		lst, _ := v.([]any)
		for _, e := range lst {
			if pinned(e, src) {
				return "", cli.Errorf("%s is already pinned", src)
			}
		}
		e := config.NewMap()
		e.Set("from", strings.ReplaceAll(src, "/32", ""))
		e.Set("wan_ip", wanIP)
		fwm.Set("snat", append(lst, e))
		return fmt.Sprintf("pinned outbound %s -> %s", src, wanIP), nil
	})
}

func runSnatRm(c *cli.Ctx, a *cli.Args) int {
	src, err := netOf(a.Str("src"))
	if err != nil {
		return c.Fail(err)
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		fwm := ctlnet.MapAt(cfg, "firewall")
		var lst []any
		if fwm != nil {
			v, _ := fwm.Get("snat")
			lst, _ = v.([]any)
		}
		var keep []any
		for _, e := range lst {
			if !pinned(e, src) {
				keep = append(keep, e)
			}
		}
		if len(keep) == len(lst) {
			return "", cli.Errorf("%s is not pinned", src)
		}
		if len(keep) > 0 {
			fwm.Set("snat", keep)
		} else {
			ctlnet.Pop(cfg, "firewall", "snat")
		}
		return "unpinned " + src, nil
	})
}

// runPresetExpand is `dmzctl fw preset expand KEY [--zone ZONE]` (R-FW-58): through the edit path, so the result validates and is confirmed.
func runPresetExpand(c *cli.Ctx, a *cli.Args) int {
	key, zone := a.Str("key"), a.Str("zone")
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		s, err := fwedit.Expand(cfg, key, zone)
		if err != nil {
			return "", cli.Errorf("%v", err)
		}
		return s, nil
	})
}
