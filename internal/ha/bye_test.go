// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"strings"
	"testing"
)

// R-HA-42 (contract ha-lease 9.5): the guard reads the peer's link-local knell. An active node's knell marks the peer as gone for the lease hook (Obs.PeerBye); a standby's changes
// the status line only; a pair that never had a knell has no `peer_bye` key.
func TestGuard_RHA42_TheLinkLocalKnellIsReadAndMovesNothing(t *testing.T) {
	cases := []struct {
		name    string
		role    string
		wantBye bool
	}{
		{"an active node's knell", "active", true},
		{"a standby's knell", "standby", false},
	}
	for _, c := range cases {
		tg := newTestGuard(t, "primary", func(cfg *Config) { cfg.Witness = "" })
		tg.setPaths(true, true)
		tg.tick()
		var doc map[string]any
		if err := json.Unmarshal([]byte(statusOf(tg)), &doc); err == nil {
			if _, has := doc["peer_bye"]; has {
				t.Fatalf("%s: no knell yet, the key must be absent", c.name)
			}
		}
		at := tg.clock.Now()
		tg.guard.LLProbe = func() []LLState {
			return []LLState{{Iface: "ens20", Up: true, Bye: &LLBye{Role: c.role, Why: "stop", At: at}}}
		}
		tg.tick()
		o := tg.guard.observe()
		if o.PeerBye != c.wantBye {
			t.Errorf("%s: PeerBye %v, want %v", c.name, o.PeerBye, c.wantBye)
		}
		st := statusOf(tg)
		if !strings.Contains(st, `"peer_bye": {"role": "`+c.role+`", "why": "stop"`) {
			t.Errorf("%s: status %s", c.name, st)
		}
		if !strings.Contains(tg.sys.logged(), "announced its stop on ens20 ("+c.role) {
			t.Errorf("%s: log %s", c.name, tg.sys.logged())
		}
	}
}

func statusOf(tg *testGuard) string {
	raw, _ := tg.sys.get(paths.HAGuardFile)
	return string(raw)
}
