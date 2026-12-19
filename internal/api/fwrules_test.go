// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestFwRules_RFW60_ByID: the rules and aliases are read by id, and add, change, move and delete each answer with the edited document (every
// other line and comment kept) and its plan, never writing the file; a stale base, an unknown id, an id in use and a change that does not validate
// are refused; the edit is a review (scope plan), a read needs scope read.
func TestFwRules_RFW60_ByID(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "firewall:\n", `firewall:
  aliases:
    - {name: web, type: host, items: [10.10.0.20]}
  rules:
    - {id: r-a, interface: lan0, action: block, proto: tcp, to: web, ports: 25}   # keep this comment
    - {id: r-b, interface: lan0, action: pass, to: self}
`, 1) + "schema_version: 2\n"
	if err := os.WriteFile(cfg, []byte(doc), 0o640); err != nil {
		t.Fatal(err)
	}
	h := Handler(s)
	code, out := call(t, h, "GET", FwRulesPath, "")
	if code != 200 || len(out["rules"].([]any)) != 2 || len(out["aliases"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	base := out["base"].(string)
	if code, out := call(t, h, "GET", FwRulesPath+"/r-b", ""); code != 200 || out["rule"].(map[string]any)["action"] != "pass" {
		t.Errorf("read r-b: %d %v", code, out)
	}
	if code, _ := call(t, h, "GET", FwRulesPath+"/r-z", ""); code != 404 {
		t.Errorf("read r-z: %d", code)
	}
	edit := func(req FwEditRequest) (int, map[string]any) {
		if req.Base == "" {
			req.Base = base
		}
		j, _ := json.Marshal(req)
		return call(t, h, "POST", FwEditPath, string(j))
	}
	at := func(i int) *int { return &i }
	ruleOrder := func(d string) string {
		var ids []string
		for _, l := range strings.Split(d, "\n") {
			if i := strings.Index(l, "id: "); i >= 0 && strings.Contains(l, "r-") {
				ids = append(ids, strings.TrimRight(strings.Fields(l[i+4:])[0], ",}"))
			}
		}
		return strings.Join(ids, " ")
	}
	for _, tc := range []struct {
		name  string
		req   FwEditRequest
		code  int
		order string // the rule ids in the answer's document
		has   string
		err   string
	}{
		{name: "add at the end", req: FwEditRequest{Kind: "rule", Op: "add", Value: json.RawMessage(`{"id":"r-c","interface":"lan0","action":"block","proto":"udp","ports":53}`)},
			code: 200, order: "r-a r-b r-c"},
		{name: "add first, an id made", req: FwEditRequest{Kind: "rule", Op: "add", At: at(0), Value: json.RawMessage(`{"interface":"lan0","action":"block"}`)},
			code: 200, has: "action: block"},
		{name: "change keeps the id", req: FwEditRequest{Kind: "rule", Op: "change", ID: "r-b", Value: json.RawMessage(`{"interface":"lan0","action":"reject","to":"self"}`)},
			code: 200, order: "r-a r-b", has: "action: reject"},
		{name: "move", req: FwEditRequest{Kind: "rule", Op: "move", ID: "r-b", At: at(0)}, code: 200, order: "r-b r-a"},
		{name: "delete", req: FwEditRequest{Kind: "rule", Op: "delete", ID: "r-a"}, code: 200, order: "r-b"},
		{name: "alias change", req: FwEditRequest{Kind: "alias", Op: "change", ID: "web", Value: json.RawMessage(`{"name":"web","type":"host","items":["10.10.0.21"]}`)},
			code: 200, has: "10.10.0.21"},
		{name: "an alias in use", req: FwEditRequest{Kind: "alias", Op: "delete", ID: "web"}, code: 422},
		{name: "an id in use", req: FwEditRequest{Kind: "rule", Op: "add", Value: json.RawMessage(`{"id":"r-a","interface":"lan0","action":"pass"}`)}, code: 400, err: "already"},
		{name: "no such id", req: FwEditRequest{Kind: "rule", Op: "delete", ID: "r-z"}, code: 400, err: "no rule"},
		{name: "a rename", req: FwEditRequest{Kind: "rule", Op: "change", ID: "r-a", Value: json.RawMessage(`{"id":"r-q","interface":"lan0","action":"pass"}`)}, code: 400, err: "keeps the id"},
		{name: "a bad move", req: FwEditRequest{Kind: "rule", Op: "move", ID: "r-a", At: at(5)}, code: 400, err: "at must be"},
		{name: "a stale base", req: FwEditRequest{Base: "00", Kind: "rule", Op: "delete", ID: "r-a"}, code: 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := edit(tc.req)
			if code != tc.code {
				t.Fatalf("%d, want %d: %v", code, tc.code, out)
			}
			if tc.err != "" && !strings.Contains(out["error"].(string), tc.err) {
				t.Errorf("error %q, want %q", out["error"], tc.err)
			}
			if code != 200 {
				return
			}
			d := out["document"].(string)
			if tc.order != "" && ruleOrder(d) != tc.order {
				t.Errorf("rules %q, want %q\n%s", ruleOrder(d), tc.order, d)
			}
			if tc.has != "" && !strings.Contains(d, tc.has) {
				t.Errorf("lacks %q\n%s", tc.has, d)
			}
			if out["plan"] == nil || out["id"] == "" {
				t.Errorf("no plan or id: %v", out)
			}
			if !strings.Contains(d, "lease_time: 3600") || (tc.req.ID != "r-a" && !strings.Contains(d, "# keep this comment")) {
				t.Errorf("the rest of the document is not kept:\n%s", d)
			}
		})
	}
	if now, _ := os.ReadFile(cfg); string(now) != doc {
		t.Error("a review wrote the file")
	}
	if needScope("POST", FwEditPath) != "plan" || needScope("GET", FwRulesPath) != "read" {
		t.Error("scopes: the edit is a review (plan), the list a read")
	}
}
