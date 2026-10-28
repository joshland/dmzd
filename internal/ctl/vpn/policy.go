// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var rangeRE = regexp.MustCompile(`^\d+-\d+$`)

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ParseRuleText is the rule of `permit|deny TARGET [proto[/ports]]` (R-CLI-34); field is "to" or "from".
func ParseRuleText(text, field string) (*config.Map, error) {
	tok := strings.Fields(text)
	if len(tok) < 2 || len(tok) > 3 {
		return nil, cli.Errorf("rule '%s': expected 'permit|deny TARGET [proto[/ports]]'", text)
	}
	if tok[0] != "permit" && tok[0] != "deny" {
		return nil, cli.Errorf("rule '%s': action must be permit or deny", text)
	}
	rule := newMap("action", tok[0], field, tok[1])
	if len(tok) == 3 {
		proto, ports, _ := strings.Cut(tok[2], "/")
		if proto != "tcp" && proto != "udp" && proto != "icmp" {
			return nil, cli.Errorf("rule '%s': protocol must be tcp, udp or icmp", text)
		}
		rule.Set("proto", proto)
		if ports != "" {
			var pl []any
			for _, x := range strings.Split(ports, ",") {
				switch {
				case isDigits(x):
					n, err := strconv.ParseInt(x, 10, 64)
					if err != nil {
						return nil, cli.Errorf("rule '%s': bad port '%s'", text, x)
					}
					pl = append(pl, n)
				case rangeRE.MatchString(x):
					pl = append(pl, x)
				default:
					return nil, cli.Errorf("rule '%s': bad port '%s'", text, x)
				}
			}
			rule.Set("ports", pl)
		}
	}
	return rule, nil
}

// policyTarget is the raw tunnel (unless force) or peer a policy command works on.
func policyTarget(cfg *config.Map, name string, forcePeer bool) (*config.Map, string, error) {
	if !forcePeer {
		if f := findTunnel(cfg, name); f != nil {
			return f.t, "tunnel " + name, nil
		}
	}
	if f := findPeer(cfg, name); f != nil {
		return f.p, "peer " + name, nil
	}
	return nil, "", cli.Errorf("no tunnel or peer named '%s'", name)
}

func ruleSource(r model.Rule) string {
	if r.Kind == "lan" {
		return "lan"
	}
	return fmt.Sprint(r.Value)
}

// R-CLI-32 `vpn policy show`.
func runPolicyShow(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		name := a.Str("target")
		var t *model.Tunnel
		var peer *model.Peer
		if !a.Bool("peer") {
			t = m.Tunnel(name)
		}
		if t == nil {
			for _, tt := range m.Tunnels() {
				for _, p := range tt.Peers {
					if peer == nil && p.Name == name {
						t, peer = tt, p
					}
				}
			}
			if peer == nil {
				return c.Failf("no tunnel or peer named '%s'", name)
			}
		}
		var pol *model.Policy
		label, own := "tunnel "+name, ""
		if peer == nil {
			pol = &t.Policy
		} else {
			pol = t.EffectivePolicy(peer)
			label = "peer " + name
			if peer.Policy == nil {
				own = " (inherited from the tunnel)"
			}
		}
		c.Printf("policy of %s%s\n  default: %s\n", label, own, pol.Default)
		for i, r := range pol.Rules {
			c.Printf("  %d. %s\n", i+1, r.Describe())
		}
		if len(pol.Rules) == 0 {
			c.Println("  (no rules)")
		}
		c.Printf("  inbound default: %s\n", pol.InboundDefault)
		for i, r := range pol.InboundRules {
			l := fmt.Sprintf("  in %d. %s from %s", i+1, r.Action, ruleSource(r))
			if r.Proto != nil && *r.Proto != "" {
				l += " " + *r.Proto
			}
			c.Println(l)
		}
		eg := "-"
		if pol.EgressIP != nil {
			eg = pol.EgressIP.String()
		}
		c.Printf("  egress_ip: %s   internet_allow_private: %s\n", eg, map[bool]string{true: "True", false: "False"}[pol.InternetAllowPrivate])
		return 0
	})
}

// intList parses the repeated integer options; a non-integer is a usage error (exit 2, R-CLI-4).
func intList(c *cli.Ctx, a *cli.Args, dest string) ([]int, bool) {
	var out []int
	for _, s := range a.List(dest) {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			fmt.Fprintf(c.Stderr, "%s: error: argument --%s: invalid int value: '%s'\n", strings.Join(a.Path, " "), dest, s)
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func uniqueDesc(l []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, n := range l {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

// deleteRules deletes the 1-based numbers (highest first); what names the list in the error.
func deleteRules(rules []any, nums []int, opt, what string) ([]any, error) {
	for _, n := range uniqueDesc(nums) {
		if n < 1 || n > len(rules) {
			return nil, cli.Errorf("--%s %d: there are %d %s", opt, n, len(rules), what)
		}
		rules = append(rules[:n-1:n-1], rules[n:]...)
	}
	return rules, nil
}

// R-CLI-34 `vpn policy set`.
func runPolicySet(c *cli.Ctx, a *cli.Args) int {
	delRule, ok := intList(c, a, "del-rule")
	if !ok {
		return 2
	}
	delIn, ok := intList(c, a, "del-inbound-rule")
	if !ok {
		return 2
	}
	if a.Str("default") == "" && len(a.List("add-rule")) == 0 && len(delRule) == 0 && a.Str("inbound-default") == "" &&
		len(a.List("add-inbound-rule")) == 0 && len(delIn) == 0 && a.Str("egress-ip") == "" && a.Str("internet-allow-private") == "" {
		return c.Failf("nothing to change (see --help)")
	}
	var add, addIn []*config.Map
	for _, t := range a.List("add-rule") {
		r, err := ParseRuleText(t, "to")
		if err != nil {
			return c.Fail(err)
		}
		add = append(add, r)
	}
	for _, t := range a.List("add-inbound-rule") {
		r, err := ParseRuleText(t, "from")
		if err != nil {
			return c.Fail(err)
		}
		addIn = append(addIn, r)
	}
	target := a.Str("target")
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		tm, _, err := policyTarget(cfg, target, a.Bool("peer"))
		if err != nil {
			return "", err
		}
		pol := gmap(gget(tm, "policy"))
		if pol == nil {
			pol = config.NewMap()
			tm.Set("policy", pol)
		}
		if d := a.Str("default"); d != "" {
			pol.Set("default", d)
		}
		var rules []any
		if v, ok := pol.Get("rules"); ok {
			rules = glist(v)
		} else {
			rules = []any{}
		}
		if rules, err = deleteRules(rules, delRule, "del-rule", "rule(s)"); err != nil {
			return "", err
		}
		for _, r := range add {
			if pos := a.Int("position"); pos != 0 {
				i := pos - 1
				if i < 0 {
					i += len(rules)
					if i < 0 {
						i = 0
					}
				}
				if i > len(rules) {
					i = len(rules)
				}
				rules = append(rules[:i:i], append([]any{r}, rules[i:]...)...)
			} else {
				rules = append(rules, r)
			}
		}
		pol.Set("rules", rules)
		inb := gmap(gget(pol, "inbound"))
		if a.Str("inbound-default") != "" || len(addIn) > 0 || len(delIn) > 0 {
			if inb == nil {
				inb = config.NewMap()
				pol.Set("inbound", inb)
			}
		}
		if d := a.Str("inbound-default"); d != "" {
			inb.Set("default", d)
		}
		if inb != nil {
			var ir []any
			if v, ok := inb.Get("rules"); ok {
				ir = glist(v)
			} else {
				ir = []any{}
			}
			if ir, err = deleteRules(ir, delIn, "del-inbound-rule", "inbound rule(s)"); err != nil {
				return "", err
			}
			for _, r := range addIn {
				ir = append(ir, r)
			}
			inb.Set("rules", ir)
		}
		if e := a.Str("egress-ip"); e != "" {
			if e == "none" {
				delKey(pol, "egress_ip")
			} else {
				pol.Set("egress_ip", e)
			}
		}
		if v := a.Str("internet-allow-private"); v != "" {
			pol.Set("internet_allow_private", v == "true")
		}
		return fmt.Sprintf("updated policy of '%s'", target), nil
	})
}
