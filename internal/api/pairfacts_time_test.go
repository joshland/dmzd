// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestPairFacts_RHA34_TimeIsOptionalBothWays: the added `time` field is omitted when 0 (so an answer of the previous release has none and the reader says
// so), and a reader that predates it decodes an answer that carries it (an N-1 node ignores the field).
func TestPairFacts_RHA34_TimeIsOptionalBothWays(t *testing.T) {
	b, _ := json.Marshal(PairFactsJSON{PairProtocol: 1})
	if strings.Contains(string(b), "time") {
		t.Fatalf("a zero time is sent: %s", b)
	}
	with, _ := json.Marshal(PairFactsJSON{PairProtocol: 1, DmzdVersion: "x", Time: 1794000000.25})
	var old struct { // the shape of the previous release's reader
		MachineIDHash   string `json:"machine_id_hash,omitempty"`
		HAInterfaceName string `json:"ha_interface,omitempty"`
		PairProtocol    int    `json:"pair_protocol"`
		DmzdVersion     string `json:"dmzd_version,omitempty"`
	}
	if err := json.Unmarshal(with, &old); err != nil || old.PairProtocol != 1 || old.DmzdVersion != "x" {
		t.Fatalf("an N-1 reader fails on the new field: %v %+v", err, old)
	}
	var back PairFactsJSON
	if err := json.Unmarshal(with, &back); err != nil || back.Time != 1794000000.25 {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}
