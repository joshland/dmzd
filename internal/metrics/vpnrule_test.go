// SPDX-License-Identifier: GPL-2.0-only

package metrics

import "testing"

// The VPN policy rules' own counters (R-VPN-15): read from the ruleset, chains pol_* and inb_* only.
func TestParseRuleCounters(t *testing.T) {
	ruleset := `{"nftables":[
	  {"metainfo":{"version":"1"}},
	  {"rule":{"table":"dmz","chain":"pol_s2s_rig2","comment":"s2s-rig2: permit lan","expr":[{"match":{}},{"counter":{"packets":12,"bytes":3456}},{"accept":null}]}},
	  {"rule":{"table":"dmz","chain":"inb_s2s_rig2","comment":"inbound s2s-rig2: permit lan","expr":[{"counter":{"packets":7,"bytes":900}},{"accept":null}]}},
	  {"rule":{"table":"dmz","chain":"input","comment":"ssh","expr":[{"counter":{"packets":99,"bytes":9999}}]}},
	  {"rule":{"table":"dmz","chain":"pol_s2s_sa","expr":[{"accept":null}]}}
	]}`
	got := parseRuleCounters(ruleset)
	want := []ruleCounter{
		{"dmz", "pol_s2s_rig2", "s2s-rig2: permit lan", 12, 3456},
		{"dmz", "inb_s2s_rig2", "inbound s2s-rig2: permit lan", 7, 900},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d counters, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("counter %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	if parseRuleCounters("not json") != nil {
		t.Error("a bad ruleset must give no counters")
	}
}
