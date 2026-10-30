// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func rangeDoc(t *testing.T, fwExtra string) (*model.Model, []string) {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}\n", fwExtra, 1)
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		return nil, errs
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m, nil
}

func nft(m *model.Model) string {
	return Render(m).File("/etc/dmz/nftables.nft").Content
}

func TestPortForwardRange(t *testing.T) {
	m, errs := rangeDoc(t, "    - {proto: tcp, port: '8000-8010', to: 10.10.0.10}\n    - {proto: udp, port: 5060, to: 10.10.0.11, to_port: 5070}\n")
	if errs != nil {
		t.Fatal(errs)
	}
	out := nft(m)
	for _, want := range []string{"tcp dport 8000-8010 counter dnat ip to 10.10.0.10 comment", "tcp dport 8000-8010 ct status dnat counter accept",
		"udp dport 5060 counter dnat ip to 10.10.0.11:5070", "udp dport 5070 ct status dnat counter accept"} {
		if !strings.Contains(out, want) {
			t.Errorf("the ruleset lacks %q", want)
		}
	}
}

func TestPortForwardRangeErrors(t *testing.T) {
	for name, tc := range map[string]struct{ fw, want string }{
		"to_port with a range": {"    - {proto: tcp, port: '8000-8010', to: 10.10.0.10, to_port: 9000}\n", "same ports"},
		"overlap":              {"    - {proto: tcp, port: '8000-8010', to: 10.10.0.10}\n    - {proto: tcp, port: 8005, to: 10.10.0.11}\n", "overlap"},
		"overlap of ranges":    {"    - {proto: tcp, port: '8000-8010', to: 10.10.0.10}\n    - {proto: tcp, port: '8010-8020', to: 10.10.0.11}\n", "overlap"},
		"other proto is fine":  {"    - {proto: tcp, port: '8000-8010', to: 10.10.0.10}\n    - {proto: udp, port: 8005, to: 10.10.0.11}\n", ""},
		"inverted":             {"    - {proto: tcp, port: '8010-8000', to: 10.10.0.10}\n", "must be an integer 1-65535"},
		"a range over 22 is fine when the WAN does not offer ssh": {"    - {proto: tcp, port: '20-30', to: 10.10.0.10}\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, errs := rangeDoc(t, tc.fw)
			got := strings.Join(errs, "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestSnatRange(t *testing.T) {
	b, _ := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	s := strings.Replace(string(b), "  port_forwards:\n", "  snat:\n    - {from: '10.10.0.20-10.10.0.23', wan_ip: 203.0.113.2}\n  port_forwards:\n", 1)
	doc, _ := config.Parse([]byte(s))
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatal(errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	out := nft(m)
	if !strings.Contains(out, "ip saddr 10.10.0.20/30 counter snat ip to 203.0.113.2") {
		t.Errorf("the range is not one /30 pin:\n%s", out)
	}
}

func TestPolicyRangeExpandsToCIDRs(t *testing.T) {
	b, _ := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	s := strings.Replace(string(b), "{action: deny, to: 10.20.0.5}", "{action: deny, to: '10.20.0.5-10.20.0.9'}", 1)
	doc, _ := config.Parse([]byte(s))
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatal(errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	var denies []string
	for _, ns := range m.Namespaces {
		for _, tun := range ns.Tunnels {
			for _, r := range tun.Policy.Rules {
				if r.Action == "deny" && r.Kind == "net" {
					denies = append(denies, r.Value.(interface{ String() string }).String())
				}
			}
		}
	}
	if strings.Join(denies, " ") != "10.20.0.5/32 10.20.0.6/31 10.20.0.8/31" {
		t.Errorf("a range must become its CIDRs in place: %v", denies)
	}
}
