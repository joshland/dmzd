// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"os"
	"testing"
)

// TestPairFacts_RHA36_ConntrackCounts: the pair-facts answer carries this node's conntrackd counts for the peer's readiness comparison; the field is omitted
// when conntrackd does not answer, and an N-1 reader decodes an answer that has it.
func TestPairFacts_RHA36_ConntrackCounts(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, b, 0o640); err != nil {
		t.Fatal(err)
	}
	s.Root = t.TempDir()
	s.ConntrackStats = func() *ConntrackCounts { return &ConntrackCounts{Internal: 700, External: 3} }
	code, out := call(t, Handler(s), "GET", "/v1/ha/pair-facts", "")
	ct, _ := out["conntrack"].(map[string]any)
	if code != 200 || ct["internal"] != float64(700) || ct["external"] != float64(3) {
		t.Fatalf("pair-facts: %d %v", code, out)
	}
	s.ConntrackStats = func() *ConntrackCounts { return nil }
	if _, out := call(t, Handler(s), "GET", "/v1/ha/pair-facts", ""); out["conntrack"] != nil {
		t.Errorf("a conntrackd that does not answer is reported: %v", out)
	}
	with, _ := json.Marshal(PairFactsJSON{PairProtocol: 1, Conntrack: &ConntrackCounts{Internal: 1}})
	var old struct {
		PairProtocol int `json:"pair_protocol"`
	}
	if err := json.Unmarshal(with, &old); err != nil || old.PairProtocol != 1 {
		t.Errorf("an N-1 reader fails on the new field: %v", err)
	}
}
