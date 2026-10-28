// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnexplain"
)

// R-CLI-28 `vpn access`.
func runAccess(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		c.Printf("%s", vpnexplain.FormatAccess(m, a.Bool("internet")))
		return 0
	})
}

// R-CLI-28, R-VPN-22 `vpn explain`.
func runExplain(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		src, err := vpnexplain.FindSource(m, a.Str("peer"))
		if err != nil {
			return c.Fail(err)
		}
		to, err := netip.ParseAddr(strings.TrimSpace(a.Str("to")))
		if err != nil || !to.Is4() {
			return c.Failf("--to: '%s' is not an IPv4 address", a.Str("to"))
		}
		q := vpnexplain.Query{To: to, Proto: a.Str("proto"), Port: int64(a.Int("port"))}
		if a.Str("from") != "" {
			f, err := netip.ParseAddr(strings.TrimSpace(a.Str("from")))
			if err != nil || !f.Is4() {
				return c.Failf("--from: '%s' is not an IPv4 address", a.Str("from"))
			}
			q.From = f
		}
		res, err := vpnexplain.Explain(m, src, q)
		if err != nil {
			return c.Fail(err)
		}
		c.Printf("%s", res.Format())
		return res.ExitCode()
	})
}

// R-CLI-29 `vpn map`.
func runMap(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		var s string
		switch a.Str("format") {
		case "mermaid":
			s = mapMermaid(m)
		case "dot":
			s = mapDot(m)
		default:
			s = mapTree(m)
		}
		c.Println(s)
		return 0
	})
}

func pad(s string, n int) string {
	if k := utf8.RuneCountInString(s); k < n {
		return s + strings.Repeat(" ", n-k)
	}
	return s
}

func ifaceList(l *model.Link) string {
	var p []string
	if l.Addr != nil {
		p = append(p, l.Addr.String())
	}
	for _, s := range l.Secondary {
		p = append(p, s.String())
	}
	return strings.Join(p, ", ")
}

func lanAddr(l *model.Lan) string {
	if l.Addr == nil {
		return ""
	}
	return l.Addr.String()
}

func mapTree(m *model.Model) string {
	var L []string
	L = append(L, "INTERNET")
	wanAddr := "dhcp"
	if m.Wan.Addr != nil {
		wanAddr = m.Wan.Addr.String()
	}
	sec := ""
	if n := len(m.Wan.Secondary); n > 0 {
		sec = fmt.Sprintf("  (+%d secondary)", n)
	}
	L = append(L, fmt.Sprintf("  └─ %s  %s%s", m.Wan.Name, wanAddr, sec))
	bird := "no"
	if m.Bird != nil {
		bird = "yes"
	}
	L = append(L, fmt.Sprintf("     main namespace  (nftables table inet dmz, bird: %s)", bird))
	lan := m.Lan0()
	L = append(L, fmt.Sprintf("     ├─ %s  %s  [LAN]", lan.Name, ifaceList(&lan.Link)))
	if h := m.Ha; h != nil {
		ha := ""
		if h.Link.Addr != nil {
			ha = h.Link.Addr.String()
		}
		L = append(L, fmt.Sprintf("     ├─ %s  %s  [HA %s, peer %s]", h.Link.Name, ha, h.Role, h.Peer))
	}
	for i, ns := range m.Namespaces {
		last := i == len(m.Namespaces)-1
		br, cont := "├─", "│  "
		if last {
			br, cont = "└─", "   "
		}
		iso := ""
		if ns.Isolated {
			iso = "  [isolated]"
		}
		L = append(L, fmt.Sprintf("     %s %s  %s/%d  → netns %s%s", br, ns.VethHost(), ns.HostIP(), ns.Transit.Bits(), ns.Name, iso))
		for _, t := range ns.Tunnels {
			ci := "clients may talk"
			if t.ClientIsolation {
				ci = "client-isolated"
			}
			L = append(L, fmt.Sprintf("     %s   %s  udp/%d  %s  (%s)", cont, t.Name, t.ListenPort, t.Addr, ci))
			for _, p := range t.Peers {
				s := vpnexplain.AccessSummary(m, t, p)
				fl := ""
				if s.NatIP != "" {
					fl = "  [INTERNET]"
				}
				kind := "client"
				if p.Site() {
					kind = "site"
				}
				ip := ""
				if p.IP != nil {
					ip = p.IP.String()
				}
				L = append(L, fmt.Sprintf("     %s      %s %s %s LAN: %s%s", cont, kind, pad(p.Name, 14), pad(ip, 14), s.LAN, fl))
			}
		}
	}
	return strings.Join(L, "\n")
}

func under(s string) string { return strings.ReplaceAll(s, "-", "_") }

func mapMermaid(m *model.Model) string {
	out := []string{"graph LR", fmt.Sprintf("  internet((Internet)) --- wan[\"%s\"]", m.Wan.Name), "  wan --- main{{\"firewall<br/>nft inet dmz\"}}",
		fmt.Sprintf("  main --- lan[\"%s %s\"]", m.Lan0().Name, lanAddr(m.Lan0()))}
	if m.Ha != nil {
		out = append(out, fmt.Sprintf("  main --- ha[\"%s HA %s\"]", m.Ha.Link.Name, m.Ha.Role))
	}
	for _, ns := range m.Namespaces {
		out = append(out, fmt.Sprintf("  main ---|%s| ns_%s[\"netns %s\"]", ns.VethHost(), under(ns.Name), ns.Name))
		for _, t := range ns.Tunnels {
			tid := "t_" + under(t.Name)
			out = append(out, fmt.Sprintf("  ns_%s --- %s[\"%s udp/%d\"]", under(ns.Name), tid, t.Name, t.ListenPort))
			for _, p := range t.Peers {
				s := vpnexplain.AccessSummary(m, t, p)
				pid := under("p_" + t.Name + "_" + p.Name)
				out = append(out, fmt.Sprintf("  %s --- %s[\"%s\"]", tid, pid, p.Name))
				if s.NatIP != "" {
					out = append(out, fmt.Sprintf("  %s -.->|internet nat| internet", pid))
				}
			}
		}
	}
	return strings.Join(out, "\n")
}

func mapDot(m *model.Model) string {
	out := []string{"digraph dmz {", "  rankdir=LR;", "  internet [shape=cloud];",
		fmt.Sprintf("  internet -> \"%s\" -> main; main [label=\"firewall\\nnft inet dmz\", shape=box];", m.Wan.Name),
		fmt.Sprintf("  main -> \"%s\\n%s\";", m.Lan0().Name, lanAddr(m.Lan0()))}
	for _, ns := range m.Namespaces {
		out = append(out, fmt.Sprintf("  main -> \"ns %s\" [label=\"%s\"];", ns.Name, ns.VethHost()))
		for _, t := range ns.Tunnels {
			out = append(out, fmt.Sprintf("  \"ns %s\" -> \"%s\\nudp/%d\";", ns.Name, t.Name, t.ListenPort))
			for _, p := range t.Peers {
				s := vpnexplain.AccessSummary(m, t, p)
				out = append(out, fmt.Sprintf("  \"%s\\nudp/%d\" -> \"%s\";", t.Name, t.ListenPort, p.Name))
				if s.NatIP != "" {
					out = append(out, fmt.Sprintf("  \"%s\" -> internet [style=dashed, label=\"nat\"];", p.Name))
				}
			}
		}
	}
	out = append(out, "}")
	return strings.Join(out, "\n")
}
