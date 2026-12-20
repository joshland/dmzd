// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// topLevelCut cuts the named top-level key blocks out of a YAML text, as the snippet test of internal/validate does.
func topLevelCut(text []byte, keys ...string) []byte {
	var out []string
	skip := false
	for _, l := range strings.SplitAfter(string(text), "\n") {
		if l != "" && l[0] != ' ' && l[0] != '#' && l[0] != '\n' && l[0] != '-' {
			skip = false
			for _, k := range keys {
				if strings.HasPrefix(l, k+":") {
					skip = true
				}
			}
		}
		if !skip {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(out, ""))
}

// TestFirewall_RFW55_SnippetsRenderAndLoad: each firewall rules snippet, merged as the snippet test merges it (two zones, office and guest), renders
// every enabled rule with its named counter, leaves a disabled one out, and the whole ruleset loads (nft -c).
func TestFirewall_RFW55_SnippetsRenderAndLoad(t *testing.T) {
	read := func(p ...string) []byte {
		b, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, p...)...))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		file     string
		counters []string
		not      []string
	}{
		{"firewall-rules.yml", []string{"rule_r_7f3a0001", "rule_r_7f3a0004"}, []string{"rule_r_7f3a0003"}},
		{"firewall-aliases.yml", []string{"rule_r_al_1", "rule_r_al_4", "al_rfc1918_4", "al_voip_ports_p", "al_dns_servers_6"}, nil},
		{"firewall-allows.yml", []string{"rule_r_ok_web", "rule_r_ok_ssh", "rule_r_ok_ping"}, nil},
		{"firewall-blocks.yml", []string{"rule_r_no_priv", "rule_r_mail_ok", "rule_r_quarantine", "reject with tcp reset"}, []string{"rule_r_later"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			node, shared, err := config.Split(read("reference", "examples", "gateway-ipsec.yml"))
			if err != nil {
				t.Fatal(err)
			}
			node = append(topLevelCut(node, "lan"), read("docs", "snippets", "node-two-zones.yml")...)
			shared = append(topLevelCut(shared, "zones", "ipsec"), read("docs", "snippets", "dhcp-two-zones.yml")...)
			shared = append(topLevelCut(shared, "firewall", "ipsec"), read("docs", "snippets", tc.file)...)
			merged, err := config.Merge(node, shared)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := config.Parse(merged)
			if err != nil {
				t.Fatal(err)
			}
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			var rs string
			for _, f := range Render(m).Files {
				if f.Path == "/etc/dmz/nftables.nft" {
					rs = f.Content
				}
			}
			for _, c := range tc.counters {
				if !strings.Contains(rs, c) {
					t.Errorf("the ruleset lacks %s", c)
				}
			}
			for _, c := range tc.not {
				if strings.Contains(rs, c) {
					t.Errorf("a disabled rule is rendered: %s", c)
				}
			}
			nftCheck(t, []byte(rs))
		})
	}
}
