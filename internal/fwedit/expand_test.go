// SPDX-License-Identifier: GPL-2.0-only

package fwedit_test

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/fwedit"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// twoZones is the standalone example in schema 2 with a second zone and local_ports entries for one zone, both, and every zone.
func twoZones(t *testing.T) *config.Map {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", `firewall:
  local_ports:
    - {proto: tcp, port: 8080, from: [10.10.0.10/32], zones: [lan0], comment: dash}
    - {proto: udp, port: "5000-5010", zones: [lan0, guest]}
    - {proto: tcp, port: 9100}
`, 1)
	doc += "schema_version: 2\n"
	v, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	cfg := v.(*config.Map)
	lan, _ := cfg.Get("lan")
	guest := config.NewMap()
	guest.Set("match", mapOf("mac", "aa:bb:cc:dd:ee:03"))
	guest.Set("name", "guest")
	guest.Set("address", "10.30.0.1/24")
	guest.Set("dhcp", mapOf("enabled", false))
	guest.Set("to_local", []any{"dns", "icmp"})
	cfg.Set("lan", []any{lan, guest})
	if errs := validate.Validate(cfg); len(errs) > 0 {
		t.Fatalf("fixture: %v", errs)
	}
	return cfg
}

func mapOf(k string, v any) *config.Map {
	m := config.NewMap()
	m.Set(k, v)
	return m
}

func dump(t *testing.T, v any) string {
	t.Helper()
	s, err := cli.Dump(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestExpand_RFW58_ExactPresets: local_ports and the dns part of lan_to_local become rules after the existing ones; the result validates, the
// presets are gone from where they were expanded and stay where they were not; the other presets are refused with the reason (Q-FW-21 A).
func TestExpand_RFW58_ExactPresets(t *testing.T) {
	for _, tc := range []struct {
		name, key, zone string
		want, not       []string
		err             string
	}{
		{name: "every local port", key: "local_ports",
			want: []string{"- id: lp-tcp-8080\n    interface: lan0\n    action: pass\n    proto: tcp\n    from:\n    - 10.10.0.10/32\n    to: self\n    ports: 8080\n    comment: 'local_ports: dash'",
				"- id: lp-udp-5000_5010\n    interface:\n    - lan0\n    - guest\n    action: pass\n    proto: udp\n    to: self\n    ports: 5000-5010",
				"- id: lp-tcp-9100\n    interface:\n    - lan0\n    - guest\n"},
			not: []string{"\n  local_ports:"}},
		{name: "one zone's local ports", key: "local_ports", zone: "guest",
			want: []string{"- id: lp-udp-5000_5010\n    interface: guest\n", "- id: lp-tcp-9100\n    interface: guest\n",
				"local_ports:\n  - proto: tcp\n    port: 8080", "port: 5000-5010\n    zones:\n    - lan0\n", "port: 9100\n    zones:\n    - lan0\n"},
			not: []string{"lp-tcp-8080"}},
		{name: "dns of every zone", key: "lan_to_local",
			want: []string{"- id: dns-lan0\n    interface: lan0\n    action: pass\n    proto: tcp/udp\n    to: self\n    ports: 53\n    comment: dns (lan_to_local)",
				"- id: dns-guest\n    interface: guest\n", "to_local:\n  - ssh\n  - dhcp\n  - icmp\n", "to_local:\n  - icmp\n"}},
		{name: "dns of one zone", key: "lan_to_local", zone: "guest",
			want: []string{"- id: dns-guest\n", "lan_to_local:\n  - ssh\n  - dhcp\n  - dns\n  - icmp\n"}, not: []string{"dns-lan0"}},
		{name: "no such zone", key: "lan_to_local", zone: "nope", err: "no LAN zone is named nope"},
		{name: "wan_to_local", key: "wan_to_local", err: "metered per source"},
		{name: "lan_to_wan", key: "lan_to_wan", err: "outgoing interface"},
		{name: "between_zones", key: "between_zones", err: "outgoing interface"},
		{name: "not a preset", key: "port_forwards", err: "is no preset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := twoZones(t)
			s, err := fwedit.Expand(cfg, tc.key, tc.zone)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if errs := validate.Validate(cfg); len(errs) > 0 {
				t.Fatalf("the result does not validate: %v\n%s", errs, dump(t, cfg))
			}
			if _, err := model.Resolve(cfg); err != nil {
				t.Fatal(err)
			}
			y := dump(t, cfg)
			for _, w := range tc.want {
				if !strings.Contains(y, w) {
					t.Errorf("lacks:\n%s\nin:\n%s", w, y)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(y, n) {
					t.Errorf("still has %q:\n%s", n, y)
				}
			}
			if s == "" {
				t.Error("no summary")
			}
		})
	}
	// twice: the ids stay unique, the new rules come after the old
	cfg := twoZones(t)
	if _, err := fwedit.Expand(cfg, "lan_to_local", "guest"); err != nil {
		t.Fatal(err)
	}
	cfg2 := cfg
	fw, _ := cfg2.Get("firewall")
	lan, _ := cfg2.Get("lan")
	lan.([]any)[1].(*config.Map).Set("to_local", []any{"dns"})
	if _, err := fwedit.Expand(cfg2, "lan_to_local", "guest"); err != nil {
		t.Fatal(err)
	}
	y := dump(t, fw)
	if a, b := strings.Index(y, "id: dns-guest\n"), strings.Index(y, "id: dns-guest-2\n"); a < 0 || b < a {
		t.Errorf("second expansion:\n%s", y)
	}
}
