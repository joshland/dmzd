// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

const rulesFW = `  aliases:
    - {name: web, type: host, items: [10.10.0.20, 10.10.0.21, '2001:db8:10::20']}
    - {name: blocked, type: network, items: [198.18.0.0/15]}
    - {name: webp, type: port, items: [80, 443, 8000-8080]}
  groups:
    inside: [lan0, ens21]
  rules:
    - {id: r-1a2b3c4d, interface: lan0, action: pass, proto: tcp, from: lan0, to: web, ports: webp, log: true, comment: desktops to the web servers}
    - {id: r-block, interface: inside, action: block, to: blocked}
    - {interface: wan0, action: reject, proto: tcp, from: '!203.0.113.0/24', to: self, ports: 2222}
    - {id: r-off, interface: lan0, action: pass, enabled: false}
    - {id: r-dns, interface: ens21, action: pass, proto: tcp/udp, to: self, ports: 53}
    - {id: r-any, interface: [lan0, ens21], action: pass}
`

// rulesDocText is the standalone example in schema 2 with a plain interface ens21, an IPv6 LAN prefix, and fw under firewall:.
func rulesDocText(t *testing.T, fw string) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", "firewall:\n"+fw, 1)
	doc = strings.Replace(doc, "  address: 10.10.0.1/24\n", "  address: 10.10.0.1/24\n  ipv6: {prefix: '2001:db8:10::/64', address: '2001:db8:10::1/64'}\n", 1)
	doc += "schema_version: 2\ninterfaces:\n  - {name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24]}\n"
	parsed, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(parsed); len(errs) > 0 {
		t.Fatalf("refused: %v", errs)
	}
	return doc
}

// nftCheck runs `nft -c` on a ruleset under `unshare -rn` (as the golden validators do); it skips where nft cannot check here. Where this kernel
// cannot load the reject expression in a user namespace, the rejects are checked as drops (their syntax is still parsed).
func nftCheck(t *testing.T, ruleset []byte) {
	t.Helper()
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not installed")
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft is not installed")
	}
	dir := t.TempDir()
	run := func(name string, b []byte) ([]byte, error) {
		f := filepath.Join(dir, name)
		_ = os.WriteFile(f, b, 0o644)
		return exec.Command("unshare", "-rn", nft, "-c", "-f", f).CombinedOutput()
	}
	if _, err := run("probe.nft", []byte("table inet t {\n chain c {\n  type filter hook input priority 0;\n  counter accept\n }\n}\n")); err != nil {
		t.Skip("nft -c cannot check a ruleset here")
	}
	if _, err := run("reject.nft", []byte("table inet t {\n chain c {\n  type filter hook input priority 0;\n  reject with icmpx admin-prohibited\n }\n}\n")); err != nil {
		ruleset = []byte(regexp.MustCompile(`reject with [a-z-]+ [a-z-]+`).ReplaceAllString(string(ruleset), "drop"))
	}
	if out, err := run("rules.nft", ruleset); err != nil {
		t.Errorf("nft -c refuses the ruleset: %v\n%s", err, out)
	}
}

// TestFirewall_RFW52_RFW55_RFW56_Rules: aliases render as named sets per family and a port set; each enabled rule renders, after the HA peer rules and
// the lock-out guard in the input chain and after the VPN jumps in the forward chain, before the presets: per family where from, to and proto admit
// it, with its named counter, its log prefix and its verdict; `to: self` only in input; a group's members; a disabled rule nowhere; a negated side
// keeps its family; and nft accepts the whole ruleset.
func TestFirewall_RFW52_RFW55_RFW56_Rules(t *testing.T) {
	nft := string(renderDoc(t, rulesDocText(t, rulesFW))["etc__dmz__nftables.nft"])
	for _, want := range []string{
		"    set al_web_4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n        elements = { 10.10.0.20/32, 10.10.0.21/32 }\n    }\n",
		"    set al_web_6 {\n        type ipv6_addr\n        flags interval\n        auto-merge\n        elements = { 2001:db8:10::20/128 }\n    }\n",
		"    set al_webp_p {\n        type inet_service\n        flags interval\n        elements = { 80, 443, 8000-8080 }\n    }\n",
		"    counter rule_r_1a2b3c4d {\n    }\n    counter rule_r_block {\n    }\n    counter rule_n3 {\n    }\n    counter rule_r_dns {\n    }\n    counter rule_r_any {\n    }\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n%s", want)
		}
	}
	chain := func(name string) []string {
		i := strings.Index(nft, "    chain "+name+" {\n")
		j := strings.Index(nft[i:], "\n    }\n")
		var out []string
		for _, l := range strings.Split(nft[i:i+j], "\n")[1:] {
			out = append(out, strings.TrimSpace(l))
		}
		return out
	}
	web4 := `iifname "lan0" ip saddr { 10.10.0.0/24 } ip daddr @al_web_4 meta l4proto tcp th dport @al_webp_p counter name rule_r_1a2b3c4d log prefix "dmz-rule r-1a2b3c4d " level info accept comment "rule r-1a2b3c4d: desktops to the web servers"`
	web6 := `iifname "lan0" ip6 saddr { 2001:db8:10::/64 } ip6 daddr @al_web_6 meta l4proto tcp th dport @al_webp_p counter name rule_r_1a2b3c4d log prefix "dmz-rule r-1a2b3c4d " level info accept comment "rule r-1a2b3c4d: desktops to the web servers"`
	block := `iifname { "lan0", "ens21" } ip daddr @al_blocked_4 counter name rule_r_block drop comment "rule r-block"`
	anyr := `iifname { "lan0", "ens21" } counter name rule_r_any accept comment "rule r-any"`
	in := []string{
		`iifname "lan0" tcp dport 22 accept comment "lock-out guard: ssh from the LAN"`, web4, web6, block,
		`iifname "wan0" ip saddr != { 203.0.113.0/24 } meta l4proto tcp th dport { 2222 } counter name rule_n3 reject with tcp reset comment "rule #3"`,
		`iifname "wan0" meta nfproto ipv6 meta l4proto tcp th dport { 2222 } counter name rule_n3 reject with tcp reset comment "rule #3"`,
		`iifname "ens21" meta l4proto { tcp, udp } th dport { 53 } counter name rule_r_dns accept comment "rule r-dns"`, anyr,
	}
	got := chain("input")
	at := slices.Index(got, in[0])
	if at < 0 || !slices.Equal(got[at:at+len(in)], in) {
		t.Errorf("input chain:\n%s", strings.Join(got, "\n"))
	} else if !strings.Contains(got[at-1], "HA peer") && !strings.Contains(got[at-1], "ct state established,related accept") && !strings.Contains(got[at-1], "icmpv6") {
		t.Errorf("the guard does not follow the fixed rules: %s", got[at-1])
	} else if !strings.Contains(got[at+len(in)], "lan ") && !strings.Contains(got[at+len(in)], "lan icmp") {
		t.Errorf("the presets do not follow the rules: %s", got[at+len(in)])
	}
	fwd := []string{web4, web6, block, anyr}
	got = chain("forward")
	at = slices.Index(got, fwd[0])
	if at < 0 || !slices.Equal(got[at:at+len(fwd)], fwd) {
		t.Errorf("forward chain:\n%s", strings.Join(got, "\n"))
	} else if !strings.Contains(got[at-1], "ct state established,related accept") && !strings.Contains(got[at-1], "icmpv6 errors") {
		t.Errorf("the rules do not follow the fixed rules: %s", got[at-1])
	}
	if strings.Contains(nft, "r-off") || strings.Contains(nft, "rule_r_off") {
		t.Error("a disabled rule is rendered")
	}
	nftCheck(t, []byte(nft))
}

// TestFirewall_RFW56_GuardOnlyWithRules: no rule, or only disabled ones, or allow_lockout: no guard; the presets render as before.
func TestFirewall_RFW56_GuardOnlyWithRules(t *testing.T) {
	for _, tc := range []struct {
		name, fw string
		guard    bool
	}{
		{"an alias only", "  aliases:\n    - {name: a, type: host, items: [10.0.0.1]}\n", false},
		{"a disabled rule", "  rules:\n    - {interface: lan0, action: block, enabled: false}\n", false},
		{"allow_lockout", "  allow_lockout: true\n  rules:\n    - {interface: lan0, action: block}\n", false},
		{"a rule", "  rules:\n    - {interface: lan0, action: block}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nft := string(renderDoc(t, rulesDocText(t, tc.fw))["etc__dmz__nftables.nft"])
			if got := strings.Contains(nft, "lock-out guard"); got != tc.guard {
				t.Errorf("guard %v, want %v", got, tc.guard)
			}
		})
	}
}
