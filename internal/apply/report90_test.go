// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestRollbackOnTimeout_RAPPLY53_RemovesUnusedNICFilesAndAddresses (report-90): the unused-NIC file that the engine added to the plan after the snapshot
// is removed by the rollback, and the static address that a removed .network file gave a link is taken off it (networkd keeps an address when the file
// that set it goes); a file the apply did not create is not touched, and no link is flushed as a whole.
func TestRollbackOnTimeout_RAPPLY53_RemovesUnusedNICFilesAndAddresses(t *testing.T) {
	m, fsys, run, clk := newMgr(t)
	fsys.Put("/etc/systemd/network/10-fedora-wan.network", "[Match]\nName=ens18\n[Network]\nDHCP=yes\nAddress=10.77.9.172/24\n", 0o644) // the owner's: stays
	p := mgrPlan("[Match]\nName=ens19\n\n[Network]\nAddress=192.168.93.1/24\nDHCP=no\n")
	// the document's WAN is the owner's static address too (bed run 2026-12-02): taking it off would cut the node from its network
	p.AddFile("/etc/systemd/network/10-dmz-wan.network", "[Match]\nName=ens18\n[Network]\nAddress=10.77.9.172/24\n", plan.Component("network"), plan.Notify("reload networkd"))
	p.AddFile("/etc/systemd/system/dmz-nic-tune.service", "[Service]\n", plan.Component("network"), plan.Notify("restart dmz-nic-tune"))
	if _, _, err := m.Apply(context.Background(), Input{Plan: p}, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	fsys.Put(UnusedNICPrefix+"ens20.network", "[Match]\nName=ens20\n[Link]\nUnmanaged=yes\n", 0o644) // written by the engine's R-NET-13 step
	run.Log = nil
	clk.Advance(6 * time.Minute)
	if _, ok := fsys.Content(UnusedNICPrefix + "ens20.network"); ok {
		t.Error("the unused-NIC file of the rolled-back apply stays")
	}
	if _, ok := fsys.Content("/etc/systemd/network/10-dmz-lan.network"); ok {
		t.Error("the apply's network file stays")
	}
	if _, ok := fsys.Content("/etc/systemd/network/10-fedora-wan.network"); !ok {
		t.Error("the owner's file was removed")
	}
	if len(run.Ran("ip addr del 192.168.93.1/24 dev ens19")) != 1 {
		t.Errorf("the address of the removed file is not taken off: %v", run.Log)
	}
	if len(run.Ran("restart dmz-nic-tune")) != 0 {
		t.Errorf("a unit the rollback removed is restarted: %v", run.Log)
	}
	if len(run.Ran("ip addr del")) != 1 || len(run.Ran("ip addr flush")) != 0 {
		t.Errorf("only the address a removed file gave is taken off: %v", run.Log)
	}
	if i, j := run.Index("networkctl reload"), run.Index("ip addr del"); i < 0 || j < i {
		t.Errorf("the address is taken off after networkd reloads: %v", run.Log)
	}
}

// TestRollback_RAPPLY53_SaysWhatIsPending (report-90): the "rolling back" line is followed by one that says the rollback ended, and a new apply refused
// while the rollback runs says that a rollback is running (and what it is waiting for), not that a confirm is awaited.
func TestRollback_RAPPLY53_SaysWhatIsPending(t *testing.T) {
	m, _, run, clk := newMgr(t)
	var out strings.Builder
	m.Out = &out
	in := Input{Plan: mgrPlan("a")}
	if _, _, err := m.Apply(context.Background(), in, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	var during error
	m.Run = hookRunner{Runner: run, on: func(argv string) {
		if during == nil && strings.HasPrefix(argv, "networkctl reload") {
			_, _, during = m.Apply(context.Background(), in, "d", nil, 0) // the lock is held by the rollback
		}
	}}
	clk.Advance(6 * time.Minute)
	s := out.String()
	i, j := strings.Index(s, "rolling back:"), strings.Index(s, "rolled back")
	if i < 0 || j < i {
		t.Errorf("the output does not say when the rollback ended:\n%s", s)
	}
	var pe *PendingError
	if !errors.As(during, &pe) || !pe.Rolling || !strings.Contains(pe.Error(), "rolling back") || strings.Contains(pe.Error(), "waiting for its confirm") {
		t.Errorf("the refusal during the rollback: %v", during)
	}
}
