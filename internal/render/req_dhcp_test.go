// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"strings"
	"testing"
)

// R-DHCP-2
func TestKea_RDHCP2_NoServedZone(t *testing.T) {
	// dhcp is enabled but not in to_local: no zone is served
	p := rqPlanEdit(t, "gateway-standalone", func(s string) string {
		return strings.Replace(s, "lan_to_local: [ssh, dhcp, dns, icmp]", "lan_to_local: [ssh, dns, icmp]", 1)
	})
	if p.File("/etc/kea/kea-dhcp4.conf") != nil {
		t.Error("a Kea file is written")
	}
	owned := false
	for _, g := range p.OwnedGlobs {
		owned = owned || g == "/etc/kea/kea-dhcp4.conf" || g == "/etc/kea/*.conf"
	}
	if !owned {
		t.Errorf("kea-dhcp4.conf not owned: %v", p.OwnedGlobs)
	}
	var found bool
	for _, s := range p.Services {
		if s.Name == "kea-dhcp4.service" {
			found = true
			if s.Enabled || s.State == nil || *s.State != "stopped" || s.Component != "dhcp" {
				t.Errorf("service %+v", s)
			}
		}
	}
	if !found {
		t.Error("kea-dhcp4.service not in the plan")
	}
	for _, k := range p.Packages {
		if k == "kea" {
			t.Error("package kea added")
		}
	}
}

// R-DHCP-3
func TestKea_RDHCP3_File(t *testing.T) {
	p := rqPlan(t, "gateway-multi-lan", "")
	f := p.File("/etc/kea/kea-dhcp4.conf")
	if f == nil {
		t.Fatal("no kea file")
	}
	if f.Owner != "root" || f.Group != "kea" || f.Mode != 0o640 || f.Component != "dhcp" || f.Validate != "kea-dhcp4 -t %s" || strings.Join(f.Notify, ",") != "restart kea" {
		t.Errorf("%+v", f)
	}
	var svc bool
	for _, s := range p.Services {
		if s.Name == "kea-dhcp4.service" && s.Enabled && s.State != nil && *s.State == "started" {
			svc = true
		}
	}
	if !svc {
		t.Error("kea-dhcp4.service not enabled and started")
	}
	var d struct {
		Dhcp4 map[string]any `json:"Dhcp4"`
	}
	if err := json.Unmarshal([]byte(f.Content), &d); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.Content, "{\n  \"Dhcp4\": {\n    \"interfaces-config\"") || !strings.HasSuffix(f.Content, "}\n") {
		t.Error("not 2-space JSON with a final newline")
	}
	ic := d.Dhcp4["interfaces-config"].(map[string]any)
	if got, _ := json.Marshal(ic["interfaces"]); string(got) != `["v20","v30"]` {
		t.Errorf("interfaces %s", got)
	}
	if ic["dhcp-socket-type"] != "raw" || ic["service-sockets-max-retries"] != 20.0 || ic["service-sockets-retry-wait-time"] != 5000.0 {
		t.Errorf("interfaces-config %v", ic)
	}
	if d.Dhcp4["valid-lifetime"] != 3600.0 || d.Dhcp4["authoritative"] != true {
		t.Errorf("lifetime/authoritative: %v %v", d.Dhcp4["valid-lifetime"], d.Dhcp4["authoritative"])
	}
	if n := len(d.Dhcp4["subnet4"].([]any)); n != 2 {
		t.Errorf("%d subnets, want one per served zone", n)
	}
	rqOrder(t, "keys", f.Content, `"interfaces-config"`, `"control-sockets"`, `"lease-database"`, `"valid-lifetime"`, `"authoritative"`, `"multi-threading"`, `"hooks-libraries"`, `"subnet4"`)
	if !strings.Contains(f.Content, `"library": "libdhcp_lease_cmds.so"`) {
		t.Error("lease_cmds hook missing")
	}
}

// R-DHCP-5
func TestKea_RDHCP5_Options(t *testing.T) {
	opts := func(p string) [][2]string {
		var d struct {
			Dhcp4 struct {
				Subnet4 []struct {
					Opt []struct{ Name, Data string } `json:"option-data"`
				} `json:"subnet4"`
			}
		}
		if err := json.Unmarshal([]byte(p), &d); err != nil {
			t.Fatal(err)
		}
		var out [][2]string
		for _, o := range d.Dhcp4.Subnet4[0].Opt {
			out = append(out, [2]string{o.Name, o.Data})
		}
		return out
	}
	kea := func(f func(string) string) string {
		return rqFile(t, rqPlanEdit(t, "gateway-standalone", f), "/etc/kea/kea-dhcp4.conf")
	}
	for _, tc := range []struct {
		name string
		edit func(string) string
		want [][2]string
	}{
		{"defaults", func(s string) string { return s },
			[][2]string{{"routers", "10.10.0.1"}, {"domain-name-servers", "10.10.0.1"}, {"domain-name", "lan.example.net"}}},
		{"dns disabled hands out wan.dns", func(s string) string {
			return strings.Replace(s, "  dns:\n    enabled: true", "  dns:\n    enabled: false", 1)
		}, [][2]string{{"routers", "10.10.0.1"}, {"domain-name-servers", "9.9.9.9, 149.112.112.112"}, {"domain-name", "lan.example.net"}}},
		{"no domain, no option", func(s string) string { return strings.Replace(s, "  domain: lan.example.net\n", "", 1) },
			[][2]string{{"routers", "10.10.0.1"}, {"domain-name-servers", "10.10.0.1"}}},
	} {
		got := opts(kea(tc.edit))
		if len(got) != len(tc.want) {
			t.Errorf("%s: %v", tc.name, got)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: option %d = %v, want %v", tc.name, i, got[i], tc.want[i])
			}
		}
	}
	// under HA the routers option is the LAN VIP
	if ha := opts(rqFile(t, rqPlan(t, "gateway-ha-vpn", ""), "/etc/kea/kea-dhcp4.conf")); ha[0] != [2]string{"routers", "10.10.0.254"} {
		t.Errorf("ha options %v", ha)
	}
}
