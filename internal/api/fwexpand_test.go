// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestFwExpand_RFW58_Review: POST /v1/firewall/expand is `dmzctl fw preset expand` as a review: the preset's rules are appended, the expanded part
// leaves the preset (local_ports gone, dns gone from the zone's to_local), every other line and comment is kept, nothing is written; a preset
// that does not expand is refused with its reason (400), a stale base is 409, and it needs scope plan.
func TestFwExpand_RFW58_Review(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", "firewall:\n  local_ports:   # keep this comment\n    - {proto: tcp, port: 8080}\n", 1) + "schema_version: 2\n"
	if err := os.WriteFile(cfg, []byte(doc), 0o640); err != nil {
		t.Fatal(err)
	}
	h := Handler(s)
	_, out := call(t, h, "GET", FwRulesPath, "")
	base, _ := out["base"].(string)
	post := func(key, zone, base string) (int, map[string]any) {
		j, _ := json.Marshal(FwExpandRequest{Base: base, Key: key, Zone: zone})
		return call(t, h, "POST", FwExpandPath, string(j))
	}

	code, out := post("local_ports", "", base)
	d, _ := out["document"].(string)
	if code != 200 || !strings.Contains(d, "lp-tcp-8080") || strings.Contains(d, "  local_ports:") || !strings.Contains(d, "port_forwards") {
		t.Errorf("local_ports: %d %v\n%s", code, out["error"], d)
	}
	if out["plan"] == nil || !strings.Contains(out["summary"].(string), "1 rule(s) appended") {
		t.Errorf("local_ports: no plan or summary: %v", out["summary"])
	}

	code, out = post("lan_to_local", "", base)
	d, _ = out["document"].(string)
	if code != 200 || !strings.Contains(d, "dns-") || !strings.Contains(d, "# keep this comment") {
		t.Errorf("lan_to_local: %d %v\n%s", code, out["error"], d)
	}
	if lan := d[strings.Index(d, "\nlan:"):strings.Index(d, "\nfirewall:")]; !strings.Contains(lan, "to_local: [ssh, dhcp, icmp]") {
		t.Errorf("lan_to_local: the zone still accepts dns by its preset\n%s", d)
	}

	if code, out := post("wan_to_local", "", base); code != 400 || !strings.Contains(out["error"].(string), "does not expand") {
		t.Errorf("wan_to_local: %d %v", code, out)
	}
	if code, _ := post("local_ports", "", "0000"); code != 409 {
		t.Errorf("stale base: %d", code)
	}
	if now, _ := os.ReadFile(cfg); string(now) != doc {
		t.Error("the review wrote the file")
	}
	if needScope("POST", FwExpandPath) != "plan" {
		t.Error("POST /v1/firewall/expand needs another scope than plan")
	}
}
