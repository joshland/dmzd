// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"strings"
	"testing"
	"time"
)

func init() { adoptSleep = func(time.Duration) {} } // no test waits for the adoption window

// R-CLI-52 F8, report-47: before the apply the takeover loads the tracking table (conntrack adopts the open connections while loose pickup is still on),
// waits, applies, then deletes the table; the rollback script deletes it too.
func TestTakeover_RCLI52_AdoptsOpenConnectionsBeforeTheApply(t *testing.T) {
	e := adopted(t)
	activeUnits(e)
	var waited time.Duration
	adoptSleep = func(d time.Duration) { waited = d }
	defer func() { adoptSleep = func(time.Duration) {} }()
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("takeover rc %d: %s", rc, e.err)
	}
	load, apply_, drop := e.run.Index("nft -f -"), e.run.Index("nft -f /etc/dmz/nftables.hold"), e.run.Index("nft delete table inet dmz-adopt")
	if load < 0 || drop < 0 || (apply_ >= 0 && load > apply_) || drop < load {
		t.Errorf("the tracking table is loaded before the apply (%d < %d) and deleted after it (%d):\n%s", load, apply_, drop, strings.Join(e.run.Log, "\n"))
	}
	if waited != AdoptWait {
		t.Errorf("the takeover waits %v for the connections to be adopted, want %v", waited, AdoptWait)
	}
	if !strings.Contains(assembleRollbackScript("1", "", "exit $RC\n"), "nft delete table inet dmz-adopt") {
		t.Error("the rollback script removes the tracking table")
	}
	if !strings.Contains(adoptRuleset, "ct state new,established,related") || strings.Contains(adoptRuleset, "drop") {
		t.Error("the tracking table only tracks: it never drops")
	}
}
