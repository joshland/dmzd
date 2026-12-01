// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"strings"
	"testing"
)

// TestAlerts_RLINK14_WanRuleFiresAndClears: the engine rule raises AL-LINK-1 for the WAN while the configuration sets wan.lldp.advertise and drops it when
// the setting is removed (Q-LINK-2 amendment: a persistent warning alert, visible as dmz_alert_firing).
func TestAlerts_RLINK14_WanRuleFiresAndClears(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plain := string(b)
	on := "schema_version: 2\n" + strings.Replace(plain, "  name: wan0\n", "  name: wan0\n  lldp: {advertise: true}\n", 1)
	if got := s.lldpWanRule()(nil, nil); len(got) != 0 {
		t.Fatalf("no key, but %+v", got)
	}
	if err := os.WriteFile(cfg, []byte(on), 0o640); err != nil {
		t.Fatal(err)
	}
	got := s.lldpWanRule()(nil, nil)
	if len(got) != 1 || got[0].ID != "AL-LINK-1" || got[0].Subject != "wan0" || got[0].Severity != "warning" {
		t.Fatalf("want AL-LINK-1 for wan0: %+v", got)
	}
	if err := os.WriteFile(cfg, []byte(plain), 0o640); err != nil {
		t.Fatal(err)
	}
	if got := s.lldpWanRule()(nil, nil); len(got) != 0 {
		t.Errorf("setting removed, but the alert holds: %+v", got)
	}
}
