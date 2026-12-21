// SPDX-License-Identifier: GPL-2.0-only

package fw

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// rulesSpec is `dmzctl fw rules [INTERFACE] [--json]` (R-FW-57): one list per interface, the fixed rules, the user rules, the presets, the default.
func rulesSpec() *cli.Spec {
	return &cli.Spec{Name: "rules", Root: cli.RootConfig, Help: "one list per interface: the fixed rules, your rules, the presets of today's keys, the default",
		Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "the same rows as JSON"}},
		Args:  []*cli.Arg{{Name: "interface", N: cli.Optional, Help: "only this interface"}},
		Run:   runRules}
}

// ruleHits reads the named rule counters of the loaded ruleset; nil when it is not loaded or cannot be read.
var ruleHits = func(c *cli.Ctx) map[string]int64 {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"nft", "-j", "list", "counters", "table", "inet", "dmz"}})
	if r.Err != nil {
		return nil
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets int64  `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(r.Stdout), &doc) != nil {
		return nil
	}
	out := map[string]int64{}
	for _, e := range doc.Nftables {
		if e.Counter != nil && strings.HasPrefix(e.Counter.Name, "rule_") {
			out[e.Counter.Name] = e.Counter.Packets
		}
	}
	return out
}

func runRules(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	lists := m.RuleLists()
	if want := a.Str("interface"); want != "" {
		var keep []model.IfaceList
		var names []string
		for _, l := range lists {
			names = append(names, l.Iface)
			if l.Iface == want {
				keep = append(keep, l)
			}
		}
		if keep == nil {
			return c.Failf("%s: no such interface (%s)", want, strings.Join(names, ", "))
		}
		lists = keep
	}
	hits := ruleHits(c)
	for i := range lists { // R-FW-57: --json carries the hits the table shows
		for j := range lists[i].Rows {
			r := &lists[i].Rows[j]
			if n, ok := hits[r.Counter]; ok && r.Counter != "" {
				r.Hits = &n
			}
		}
	}
	if a.Bool("json") {
		b, _ := json.MarshalIndent(lists, "", "  ")
		c.Println(string(b))
		return 0
	}
	for i, l := range lists {
		if i > 0 {
			c.Println()
		}
		c.Printf("%s  (%s, %s)\n", l.Iface, l.Kind, orNone(strings.Join(l.Nets, ", ")))
		if l.Kind == "loopback" { // Q-NET-12: the box's own address; rules for it name the interface the traffic arrives on, with `to:` this address or self
			c.Println("  the box's own address: no rule names this interface; traffic to it arrives on another interface (to: self matches it)")
			continue
		}
		t := [][]string{{"#", "ACTION", "PROTO", "FROM", "TO", "PORTS", "HITS", "ORIGIN"}}
		for _, r := range l.Rows {
			num, hit := "-", "-"
			if r.Num > 0 {
				num = strconv.Itoa(r.Num)
			}
			if n, ok := hits[r.Counter]; ok && r.Counter != "" {
				hit = strconv.FormatInt(n, 10)
			}
			origin := r.Origin
			if r.Disabled {
				origin += " [disabled]"
			}
			t = append(t, []string{num, r.Action, r.Proto, r.From, r.To, r.Ports, hit, origin})
		}
		fmt.Fprint(c.Stdout, cli.Table(t))
	}
	return 0
}

func orNone(s string) string {
	if s == "" {
		return "no address"
	}
	return s
}
