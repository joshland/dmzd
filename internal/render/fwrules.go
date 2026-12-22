// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// The rule model, phase 1 (Q-FW-21 A): aliases as named sets (R-FW-52), rules in on an interface (R-FW-55), the lock-out guard (R-FW-56).

// fwAliasSet is the set name of an alias for a family ("4", "6") or its ports ("p").
func fwAliasSet(name, kind string) string { return "al_" + name + "_" + kind }

// fwRuleDecls are the alias sets and the rule counters, after the other sets and counters of the table (R-FW-52, R-FW-55).
func fwRuleDecls(m *model.Model) []string {
	var out []string
	for _, a := range m.Firewall.Aliases {
		if a.Type == "port" {
			ps := make([]string, len(a.Ports))
			for i, p := range a.Ports {
				ps[i] = p.String()
			}
			out = append(out, "    set "+fwAliasSet(a.Name, "p")+" {", "        type inet_service", "        flags interval", "        elements = { "+strings.Join(ps, ", ")+" }", "    }")
			continue
		}
		if n4 := model.Nets4(a.Nets); len(n4) > 0 {
			out = append(out, fwSetT(fwAliasSet(a.Name, "4"), "ipv4_addr", n4)...)
		}
		if n6 := model.Nets6(a.Nets); len(n6) > 0 {
			out = append(out, fwSetT(fwAliasSet(a.Name, "6"), "ipv6_addr", n6)...)
		}
	}
	seen := map[string]bool{}
	for _, r := range m.Firewall.Rules {
		if c := r.CounterName(); r.Enabled && !seen[c] {
			seen[c] = true
			out = append(out, "    counter "+c+" {", "    }")
		}
	}
	return out
}

type fwRuleLine struct{ rule, comment string }

// fwGuard is the lock-out guard (R-FW-56): with an enabled rule and without allow_lockout, ssh (and the API) from the LAN zones that allow it, before the rules.
func fwGuard(m *model.Model) []fwRuleLine {
	if m.Firewall.AllowLockout || !slices.ContainsFunc(m.Firewall.Rules, func(r model.FwRule) bool { return r.Enabled }) {
		return nil
	}
	var ssh, api []string
	for _, l := range m.Lans {
		svc := m.Firewall.LanToLocal
		if l.ToLocal != nil {
			svc = l.ToLocal
		}
		if slices.Contains(svc, "ssh") {
			ssh = append(ssh, l.Name)
		}
		if slices.Contains(svc, "api") {
			api = append(api, l.Name)
		}
	}
	var out []fwRuleLine
	if len(ssh) > 0 {
		out = append(out, fwRuleLine{"iifname " + fwIfs(ssh) + " tcp dport 22 accept", "lock-out guard: ssh from the LAN"})
	}
	if len(api) > 0 {
		out = append(out, fwRuleLine{"iifname " + fwIfs(api) + " tcp dport " + strconv.Itoa(fwAPIPort) + " accept", "lock-out guard: dmzd api"})
	}
	return out
}

// ruleDevs are the devices of a rule's interface names: a VPN zone's link vh-<ns> for its name (R-FW-61).
func ruleDevs(m *model.Model, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = m.RuleDev(n)
	}
	return out
}

// fwVPNSpoof are, for each VPN zone an enabled rule names as its interface (R-FW-61), the drop of what comes in on its link from outside its
// networks, per family: without a rule the VPN jumps only match the tunnels' sources, and a rule placed before them must not widen that.
func fwVPNSpoof(m *model.Model) []fwRuleLine {
	named := map[string]bool{}
	for _, r := range m.Firewall.Rules {
		if r.Enabled {
			for _, n := range r.Ifaces {
				named[n] = true
			}
		}
	}
	var out []fwRuleLine
	for _, ns := range m.Namespaces {
		if !named[ns.Name] || m.RuleDev(ns.Name) == ns.Name {
			continue
		}
		head := `iifname "` + ns.VethHost() + `" `
		c := "vpn zone " + ns.Name + ": only its own sources (R-FW-61)"
		nets := ns.ZoneNets()
		for _, f := range []struct {
			fam, proto string
			n          []netip.Prefix
		}{{"ip", "ipv4", model.Nets4(nets)}, {"ip6", "ipv6", model.Nets6(nets)}} {
			if len(f.n) == 0 {
				out = append(out, fwRuleLine{head + "meta nfproto " + f.proto + " jump drop_log", c})
			} else {
				out = append(out, fwRuleLine{head + f.fam + " saddr != " + fwNets(f.n) + " jump drop_log", c})
			}
		}
	}
	return out
}

// fwUserRules are the enabled rules for the input (input true) or the forward chain (R-FW-55): every rule in input, every rule but a self-only
// one in forward; per family where from, to and proto admit it, once without a family match when neither side names an address.
func fwUserRules(m *model.Model, input bool) []fwRuleLine {
	var out []fwRuleLine
	for _, r := range m.Firewall.Rules {
		if !r.Enabled || (!input && r.To.Self && len(r.To.Items) == 0) {
			continue
		}
		head := "iifname " + fwIfs(ruleDevs(m, r.Ifaces)) + " "
		tail := fwRuleTail(r)
		comment := "rule " + r.Label()
		if r.Comment != "" {
			comment += ": " + r.Comment
		}
		to := r.To
		if input && to.Self { // in the input chain the destination is the box: self matches without an address
			to = model.RuleSide{Any: true}
		}
		if r.From.Any && to.Any {
			out = append(out, fwRuleLine{head + tail, comment})
			continue
		}
		for _, fam := range []string{"ip", "ip6"} {
			if (fam == "ip" && r.Proto == "ipv6-icmp") || (fam == "ip6" && r.Proto == "icmp") {
				continue
			}
			src, ok1 := fwRuleMatch(m, r.From, fam, "saddr")
			dst, ok2 := fwRuleMatch(m, to, fam, "daddr")
			if !ok1 || !ok2 {
				continue
			}
			if src == "" && dst == "" { // a negated side with nothing of this family: the family itself must still be matched
				src = map[string]string{"ip": "meta nfproto ipv4 ", "ip6": "meta nfproto ipv6 "}[fam]
			}
			out = append(out, fwRuleLine{head + src + dst + tail, comment})
		}
	}
	return out
}

// fwRuleMatch is one side's address match in a family: "" for any, false when the side has nothing of the family (the rule is then not rendered
// in it), and for a negated side without the family "" (everything else matches).
func fwRuleMatch(m *model.Model, s model.RuleSide, fam, dir string) (string, bool) {
	if s.Any || (s.Self && len(s.Items) == 0) {
		return "", true
	}
	kind := "4"
	if fam == "ip6" {
		kind = "6"
	}
	want4 := fam == "ip"
	var nets []netip.Prefix
	var alias string
	for _, it := range s.Items {
		if a := m.Firewall.Alias(it); a != nil {
			fn := famOf(a.Nets, want4)
			if len(fn) > 0 && len(s.Items) == 1 {
				alias = fwAliasSet(a.Name, kind)
			}
			nets = append(nets, fn...)
			continue
		}
		if n := m.IfaceNets(it); n != nil {
			nets = append(nets, famOf(n, want4)...)
			continue
		}
		if p, err := netip.ParsePrefix(it); err == nil && p.Addr().Is4() == want4 {
			nets = append(nets, p.Masked())
		} else if a, err := netip.ParseAddr(it); err == nil && a.Is4() == want4 {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if len(nets) == 0 {
		return "", s.Neg
	}
	op := ""
	if s.Neg {
		op = "!= "
	}
	if alias != "" {
		return fam + " " + dir + " " + op + "@" + alias + " ", true
	}
	return fam + " " + dir + " " + op + fwNets(nets) + " ", true
}

func famOf(l []netip.Prefix, v4 bool) []netip.Prefix {
	if v4 {
		return model.Nets4(l)
	}
	return model.Nets6(l)
}

// fwRuleTail is the protocol, the ports, the counter, the log and the verdict of a rule (R-FW-55).
func fwRuleTail(r model.FwRule) string {
	var b strings.Builder
	switch r.Proto {
	case "tcp", "udp", "icmp", "ipv6-icmp":
		b.WriteString("meta l4proto " + r.Proto + " ")
	case "tcp/udp":
		b.WriteString("meta l4proto { tcp, udp } ")
	}
	if !r.FromPorts.Empty() {
		b.WriteString("th sport " + fwRulePorts(r.FromPorts) + " ")
	}
	if !r.Ports.Empty() {
		b.WriteString("th dport " + fwRulePorts(r.Ports) + " ")
	}
	b.WriteString("counter name " + r.CounterName() + " ")
	if r.Log {
		b.WriteString(`log prefix "dmz-rule ` + r.Label() + ` " level info `)
	}
	switch {
	case r.Action == "pass":
		b.WriteString("accept")
	case r.Action == "block":
		b.WriteString("drop")
	case r.Proto == "tcp":
		b.WriteString("reject with tcp reset")
	default:
		b.WriteString("reject with icmpx admin-prohibited")
	}
	return b.String()
}

func fwRulePorts(p model.RulePorts) string {
	if p.Alias != "" {
		return "@" + fwAliasSet(p.Alias, "p")
	}
	s := make([]string, len(p.Ranges))
	for i, r := range p.Ranges {
		s[i] = r.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}
