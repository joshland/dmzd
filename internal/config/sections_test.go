// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"strings"
	"testing"
)

const secDoc = `# my gateway
hostname: gw-a   # this node
firewall:
  lan_to_wan: [https]   # keep tight
vpn: {}
monitor:
  detail: true
`

func TestSections(t *testing.T) {
	got, err := Sections([]byte(secDoc), []string{"firewall", "monitor", "dns"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.Contains(got["firewall"], "lan_to_wan") || !strings.Contains(got["monitor"], "detail: true") {
		t.Errorf("sections: %v", got)
	}
}

func TestReplaceSections_KeepsTheRest(t *testing.T) {
	out, err := ReplaceSections([]byte(secDoc), []string{"firewall", "monitor", "dns"},
		map[string]string{"firewall": "lan_to_wan: [https, ssh]\n", "dns": "forwarders: [9.9.9.9]\n"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# my gateway", "hostname: gw-a", "this node", "ssh", "forwarders", "vpn: {}"} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "monitor") || strings.Contains(s, "keep tight") {
		t.Errorf("a removed or replaced section is still there:\n%s", s)
	}
	v, err := Parse(out)
	if err != nil || v == nil {
		t.Fatalf("the result does not load: %v", err)
	}
}

func TestReplaceSections_NotAMapping(t *testing.T) {
	if _, err := ReplaceSections([]byte("- a\n"), []string{"x"}, nil); err == nil {
		t.Error("a list document must be refused")
	}
}
