// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
)

// TestPeerRaw_R11_10_3 checks that a newer peer's keys are echoed in the order received, bounded, and never reach the machine's decisions.
func TestPeerRaw_R11_10_3(t *testing.T) {
	body := `{"role": "primary", "vrrp": "MASTER", "ready": true, "future": {"a": [1, 2.5, "x"], "b": null}, "hold": false, "reason": "r", ` +
		`"phase": "active", "syncing": null, "wan_holder": true, "lease": null, "time": 1700000000, "zz": "é"}`
	o := peerRaw([]byte(body))
	got := pyEncode(o)
	want := `{"role": "primary", "vrrp": "MASTER", "ready": true, "future": {"a": [1, 2.5, "x"], "b": null}, "hold": false, "reason": "r", ` +
		`"phase": "active", "syncing": null, "wan_holder": true, "lease": null, "time": 1700000000, "zz": "\u00e9"}`
	if got != want {
		t.Errorf("echo:\n got %s\nwant %s", got, want)
	}
	if peerRaw([]byte(`[1]`)) != nil || peerRaw([]byte(`{"a":1} x`)) != nil || peerRaw([]byte(`nope`)) != nil {
		t.Error("a non-object or trailing garbage must not be echoed")
	}
	// too many keys: only the known ones survive
	var b strings.Builder
	b.WriteString(`{"role": "primary", "ready": true`)
	for i := 0; i < 40; i++ {
		b.WriteString(`, "x` + strings.Repeat("k", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `": 1`)
	}
	b.WriteString(`}`)
	if o := peerRaw([]byte(b.String())); len(o) != 2 {
		t.Errorf("an over-long answer keeps the known keys: %v", o)
	}
	// too deep
	if o := peerRaw([]byte(`{"role": "p", "d": [[[[[[1]]]]]]}`)); o != nil {
		t.Errorf("a too deep answer must not be echoed: %v", o)
	}
	// the typed state is unaffected by unknown keys
	p := &PeerState{Role: "primary", VRRP: "MASTER", Raw: peerRaw([]byte(`{"role": "primary", "vrrp": "BACKUP", "extra": 1}`))}
	if (Obs{Peer: p}).peerActive() != true {
		t.Error("a decision read the raw echo")
	}
}
