// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// R-HA-18, Q-HA-12: a differing section is AL-HA-15 after the hold; equal sections, an unreachable peer and a switched-off sync raise nothing.
func TestHADriftConds_QHA12(t *testing.T) {
	local := map[string]string{"firewall": "a", "dns": "b", "vpn": "c"}
	peer := map[string]string{"firewall": "a", "dns": "X", "vpn": "c"}
	got := HADriftConds(local, peer, nil, false, false)
	if len(got) != 1 || got[0].ID != "AL-HA-15" || got[0].Subject != "dns" || got[0].For != DriftHold {
		t.Fatalf("%+v", got)
	}
	if c := HADriftConds(local, local, nil, false, false); len(c) != 0 {
		t.Fatalf("equal sections raised %+v", c)
	}
	if c := HADriftConds(local, peer, errors.New("down"), false, false); len(c) != 0 {
		t.Fatalf("an unreachable peer raised %+v", c)
	}
	if c := HADriftConds(local, peer, nil, true, false); len(c) != 0 {
		t.Fatalf("an intended difference (sync off) raised %+v", c)
	}
	if c := HADriftConds(local, map[string]string{}, nil, false, false); len(c) != 3 {
		t.Fatalf("a peer without the sections: %+v", c)
	}
}

// Q-HA-12: a failed sync is AL-HA-16 with the clear message; none when it worked or when sync is switched off.
func TestSyncFailConds_QHA12(t *testing.T) {
	fails := []SyncFail{{Kind: "push", Cause: "unreachable", Message: "This node could not send its shared configuration to the peer: the peer cannot be reached. Nothing was sent."}}
	got := SyncFailConds(fails, false)
	if len(got) != 1 || got[0].ID != "AL-HA-16" || got[0].Subject != "push" || got[0].Reason != fails[0].Message {
		t.Fatalf("%+v", got)
	}
	if c := SyncFailConds(nil, false); len(c) != 0 {
		t.Fatalf("no failure raised %+v", c)
	}
	if c := SyncFailConds(fails, true); len(c) != 0 {
		t.Fatalf("sync off raised %+v", c)
	}
}

// R-CLI-39, Q-APPLY-11: maintenance that stays on past the limit is AL-HA-17 (dmzd never reverts it); nothing before the limit, when it is off,
// or when its age is unknown.
func TestMaintenanceLongConds_RCLI39(t *testing.T) {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	got := MaintenanceLongConds(true, now.Add(-5*time.Hour), now, MaintenanceLimit)
	if len(got) != 1 || got[0].ID != "AL-HA-17" || got[0].Severity != "warning" || !strings.Contains(got[0].Reason, "5h") {
		t.Fatalf("%+v", got)
	}
	for name, c := range map[string][]Cond{
		"before the limit": MaintenanceLongConds(true, now.Add(-3*time.Hour), now, MaintenanceLimit),
		"off":              MaintenanceLongConds(false, now.Add(-9*time.Hour), now, MaintenanceLimit),
		"age unknown":      MaintenanceLongConds(true, time.Time{}, now, MaintenanceLimit),
	} {
		if len(c) != 0 {
			t.Errorf("%s raised %+v", name, c)
		}
	}
}

// R-HA-57: AL-HA-32 (info) for a block, or the switch, that has stood longer than the limit; none before it, none without a start.
func TestSyncBlockLongConds_RHA57(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	got := SyncBlockLongConds(map[string]time.Time{
		"routing":  now.Add(-8 * 24 * time.Hour),
		"firewall": now.Add(-2 * 24 * time.Hour),
		"sync off": {},
	}, "BGP migration", now, 7*24*time.Hour)
	if len(got) != 1 || got[0].ID != "AL-HA-32" || got[0].Subject != "routing" || got[0].Severity != "info" ||
		!strings.Contains(got[0].Reason, "8 days (BGP migration)") || !strings.Contains(got[0].Reason, "sync.block") {
		t.Fatalf("got %+v", got)
	}
}
