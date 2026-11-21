// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"errors"
	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

var t0 = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

func mgrPlan(content string) *plan.Plan {
	p := &plan.Plan{}
	p.AddFile("/etc/systemd/network/10-dmz-lan.network", content, plan.Component("network"), plan.Notify("reload networkd"))
	p.AddFile("/etc/nftables.conf", "include", plan.Component("firewall"), plan.Notify("reload nftables"))
	p.AddService("kea-dhcp4.service", "dhcp", true, "started")
	p.Own("/etc/systemd/network/*-dmz-*")
	return p
}

func newMgr(t *testing.T) (*Manager, *MemFS, *FakeRunner, *FakeClock) {
	t.Helper()
	fsys := NewMemFS()
	run := &FakeRunner{}
	run.On(`^wg genkey$`, Result{Stdout: "cHJpdmF0ZS1rZXktZm9yLXRlc3Rz\n"})
	run.On(`^wg pubkey$`, Result{Stdout: "cHVibGljLWtleS1mb3ItdGVzdHM=\n"})
	run.On(`^systemctl is-enabled `, Result{Stdout: "disabled\n", Code: 1})
	run.On(`^systemctl is-active `, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^nft list table inet dmz`, Result{})
	run.On(`^ip -d -j link show`, Result{Stdout: "[]"})
	run.On(`^ip -j link show`, Result{Stdout: "[]"})
	opt := DefaultOptions()
	opt.ManagePackages, opt.ManageResolvConf = false, false
	clk := NewFakeClock(t0)
	return NewManager(opt, fsys, run, clk, "1.1.2", nil), fsys, run, clk
}

// TestPlanHash_RAPPLY51 (Q-APPLY-5): the hash covers the document, the rendering with the version, and the observed facts the diff read.
func TestPlanHash_RAPPLY51(t *testing.T) {
	m, fsys, _, _ := newMgr(t)
	in := Input{Plan: mgrPlan("a")}
	a := m.Plan(context.Background(), in, "doc1")
	if a.Hash == "" || a.Empty() || len(a.Effects) == 0 {
		t.Fatalf("plan: %+v", a)
	}
	if b := m.Plan(context.Background(), in, "doc1"); b.Hash != a.Hash {
		t.Error("the hash of an unchanged input differs")
	}
	if b := m.Plan(context.Background(), in, "doc2"); b.Hash == a.Hash || b.Why(a) != "the configuration document changed" {
		t.Errorf("document change: %q", b.Why(a))
	}
	if b := m.Plan(context.Background(), Input{Plan: mgrPlan("b")}, "doc1"); b.Hash == a.Hash || !strings.Contains(b.Why(a), "rendered plan") {
		t.Errorf("render change: %q", b.Why(a))
	}
	m.Version = "9.9"
	if b := m.Plan(context.Background(), in, "doc1"); !strings.Contains(b.Why(a), "dmzd version") {
		t.Errorf("version change: %q", b.Why(a))
	}
	m.Version = "1.1.2"
	fsys.Put("/etc/nftables.conf", "edited by hand", 0o644) // a fact the diff read
	if b := m.Plan(context.Background(), in, "doc1"); !strings.Contains(b.Why(a), "file:/etc/nftables.conf") {
		t.Errorf("host change: %q", b.Why(a))
	}
	// facts the diff did not read do not matter
	fsys.Put("/var/lib/dhcp/leases", "renewed", 0o644)
	fsys.Put("/etc/nftables.conf", "include", 0o644)
	if b := m.Plan(context.Background(), in, "doc1"); b.Parts.Observed == "" {
		t.Error("no observed digest")
	}
}

// TestApplyConfirm_RAPPLY52_53: apply arms the timer, a second apply is refused, confirm cancels the timer and drops the snapshot.
func TestApplyConfirm_RAPPLY52_53(t *testing.T) {
	m, fsys, _, clk := newMgr(t)
	in := Input{Plan: mgrPlan("a")}
	plan1 := m.Plan(context.Background(), in, "d")
	p, _, err := m.Apply(context.Background(), in, "d", plan1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Window != DefaultWindow || !p.Deadline.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("pending %+v", p)
	}
	if _, _, err := m.Apply(context.Background(), in, "d", nil, 0); err == nil || !errors.As(err, new(*PendingError)) {
		t.Errorf("a second apply must be refused: %v", err)
	}
	fsys.Put("/etc/dmz/gateway.yml", "a: 1\n", 0o644)
	if err := m.Confirm(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	if rec, ok := fsys.Content(applied.File); !ok || !strings.Contains(rec, `"sha256":"`) || !strings.Contains(rec, t0.UTC().Format(time.RFC3339)) { // R-CLI-61
		t.Errorf("the confirmed apply is not recorded: %q", rec)
	}
	clk.Advance(time.Hour)
	if c, _ := fsys.Content("/etc/nftables.conf"); c != "include\n" {
		t.Errorf("a confirmed apply was rolled back: %q", c)
	}
	if _, ok := fsys.Content(StateDir + "/snapshot.json"); ok {
		t.Error("the snapshot outlived the confirm")
	}
	if m.Status() != nil {
		t.Error("still pending after the confirm")
	}
	if err := m.Confirm(context.Background(), p.ID); err == nil {
		t.Error("confirming twice must fail")
	}
}

// TestRollbackOnTimeout_RAPPLY53: an unconfirmed apply is rolled back when the timer expires: old content, files it created removed,
// units as they were, the handlers that the restored files drive, and generated keys left alone.
func TestRollbackOnTimeout_RAPPLY53(t *testing.T) {
	m, fsys, run, clk := newMgr(t)
	fsys.Put("/etc/systemd/network/10-dmz-lan.network", "old", 0o644)
	fsys.Put("/etc/dmz/wg/t1/private.key", "KEY", 0o600)
	in := Input{Plan: mgrPlan("new"), Extras: Extras{Tunnels: []string{"t1"}}}
	p, _, err := m.Apply(context.Background(), in, "d", nil, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := fsys.Content("/etc/systemd/network/10-dmz-lan.network"); c != "new\n" {
		t.Fatalf("apply did not install: %q", c)
	}
	run.Log = nil
	clk.Advance(119 * time.Second)
	if m.Status() == nil {
		t.Fatal("rolled back too early")
	}
	clk.Advance(2 * time.Second)
	if c, _ := fsys.Content("/etc/systemd/network/10-dmz-lan.network"); c != "old" {
		t.Errorf("not restored: %q", c)
	}
	if _, ok := fsys.Content("/etc/nftables.conf"); ok {
		t.Error("a file the apply created was not removed")
	}
	if c, _ := fsys.Content("/etc/dmz/wg/t1/private.key"); c != "KEY" {
		t.Error("a generated key was touched")
	}
	for _, want := range []string{"networkctl reload", "systemctl daemon-reload"} {
		if len(run.Ran(want)) == 0 {
			t.Errorf("rollback did not run %q: %v", want, run.Log)
		}
	}
	if len(run.Ran("nft -f /etc/nftables.conf")) != 0 {
		t.Error("nftables reloaded from a file that no longer exists")
	}
	if m.Status() != nil {
		t.Error("still pending after the rollback")
	}
	if _, ok := fsys.Content(StateDir + "/diagnostics-" + p.ID + ".txt"); !ok {
		t.Error("no diagnostics were collected before the rollback")
	}
	// the next apply is allowed again
	if _, _, err := m.Apply(context.Background(), in, "d", nil, 0); err != nil {
		t.Errorf("apply after the rollback: %v", err)
	}
}

// TestRollbackUnitStates_QAPPLY8: units come back as they were.
func TestRollbackUnitStates_RAPPLY52(t *testing.T) {
	m, _, run, clk := newMgr(t)
	run.On(`^systemctl is-enabled kea-dhcp4`, Result{Stdout: "disabled\n", Code: 1})
	run.On(`^systemctl is-active kea-dhcp4`, Result{Stdout: "inactive\n", Code: 3})
	in := Input{Plan: mgrPlan("a")}
	if _, _, err := m.Apply(context.Background(), in, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	// after the apply the fake host says kea is enabled and running
	run.On(`^systemctl is-enabled kea-dhcp4`, Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active kea-dhcp4`, Result{Stdout: "active\n"})
	run.Log = nil
	clk.Advance(6 * time.Minute)
	if len(run.Ran("systemctl disable kea-dhcp4.service")) == 0 || len(run.Ran("systemctl stop kea-dhcp4.service")) == 0 {
		t.Errorf("kea not put back: %v", run.Log)
	}
}

// TestStalePlanRefused_RAPPLY51: the host changed after the plan was made.
func TestStalePlanRefused_RAPPLY51(t *testing.T) {
	m, fsys, _, _ := newMgr(t)
	in := Input{Plan: mgrPlan("a")}
	old := m.Plan(context.Background(), in, "d")
	fsys.Put("/etc/nftables.conf", "hand edit", 0o644)
	_, _, err := m.Apply(context.Background(), in, "d", old, 0)
	var se *StalePlanError
	if !errors.As(err, &se) || !strings.Contains(se.Why, "file:/etc/nftables.conf") {
		t.Fatalf("err = %v", err)
	}
	if _, ok := fsys.Content("/etc/systemd/network/10-dmz-lan.network"); ok {
		t.Error("a stale plan was applied")
	}
}

// TestFailedApplyRollsBack_RAPPLY52: a failure collects diagnostics and rolls back at once.
func TestFailedApplyRollsBack_RAPPLY52(t *testing.T) {
	m, fsys, run, _ := newMgr(t)
	p := mgrPlan("a")
	p.AddFile("/etc/dmz/bad", "x", plan.Component("firewall"), plan.Validate("badcheck %s"))
	fsys.Put("/etc/systemd/network/10-dmz-lan.network", "old", 0o644)
	run.On(`^sh -c badcheck`, Result{Code: 1, Stderr: "no"})
	// the preview skips validate commands, so the failure comes from the live run
	_, _, err := m.Apply(context.Background(), Input{Plan: p}, "d", nil, 0)
	if err == nil {
		t.Fatal("expected a failure")
	}
	if c, _ := fsys.Content("/etc/systemd/network/10-dmz-lan.network"); c != "old" {
		t.Errorf("not rolled back: %q", c)
	}
	if m.Status() != nil {
		t.Error("pending after a failed apply")
	}
	found := false
	for _, f := range fsys.Paths() {
		if strings.Contains(f, "diagnostics-") {
			found = true
		}
	}
	if !found {
		t.Error("no diagnostics")
	}
}

// TestRecoverAtBoot_QAPPLY3: a pending apply found at start is rolled back.
func TestRecoverAtBoot_QAPPLY3(t *testing.T) {
	m, fsys, _, _ := newMgr(t)
	fsys.Put("/etc/systemd/network/10-dmz-lan.network", "old", 0o644)
	if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("new")}, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	// the box restarts: a new manager reads the state from disk
	m2, _, run2, _ := newMgr(t)
	m2.FS, m2.Run = fsys, run2
	run2.On(`^ip`, Result{})
	if err := m2.RecoverAtBoot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c, _ := fsys.Content("/etc/systemd/network/10-dmz-lan.network"); c != "old" {
		t.Errorf("not restored at boot: %q", c)
	}
	if m2.Status() != nil {
		t.Error("pending after recovery")
	}
	// nothing pending: a no-op
	if err := m2.RecoverAtBoot(context.Background()); err != nil {
		t.Error(err)
	}
}

// TestWindowLimits_QAPPLY1: 1 to 60 minutes.
func TestWindowLimits_QAPPLY1(t *testing.T) {
	m, _, _, _ := newMgr(t)
	for _, w := range []time.Duration{30 * time.Second, 61 * time.Minute} {
		if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "d", nil, w); err == nil {
			t.Errorf("window %v accepted", w)
		}
	}
	if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "d", nil, 60*time.Minute); err != nil {
		t.Errorf("60 minutes refused: %v", err)
	}
}

// TestBlockedPlanShowsTheCut_RAPPLY50: a plan that would cut the management session says so, and is not applied.
func TestBlockedPlanShowsTheCut_RAPPLY50(t *testing.T) {
	m, fsys, run, _ := newMgr(t)
	m.Opt.ManagementDevices = []string{"ens18"}
	fsys.Put("/etc/systemd/network/05-dmz-link-br0.netdev", "[NetDev]\nName=br0\n", 0o644)
	run.On(`^ip -d -j link show`, Result{Stdout: `[{"ifname":"br0","linkinfo":{"info_kind":"bridge"}},{"ifname":"ens18","master":"br0"}]`})
	cp := m.Plan(context.Background(), Input{Plan: &plan.Plan{}}, "d")
	if len(cp.Blocked) != 1 || cp.Error == "" || !strings.Contains(strings.Join(cp.Effects, "\n"), "WOULD CUT your management session") {
		t.Errorf("plan: blocked=%v error=%q effects=%v", cp.Blocked, cp.Error, cp.Effects)
	}
	if _, _, err := m.Apply(context.Background(), Input{Plan: &plan.Plan{}}, "d", nil, 0); err == nil {
		t.Error("a blocked apply must be refused")
	}
	if len(run.Ran("ip link del")) != 0 {
		t.Error("a link was deleted")
	}
}

// TestApply_RAPPLY54_TwoConcurrentAppliesOneWins: two Apply calls at once never both run (A-1, report-06).
func TestApply_RAPPLY54_TwoConcurrentAppliesOneWins(t *testing.T) {
	m, _, _, _ := newMgr(t)
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, errs[i] = m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "doc", nil, 0)
		}()
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var busy *BusyError
		var pend *PendingError
		switch {
		case err == nil:
			ok++
		case errors.As(err, &busy), errors.As(err, &pend):
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d applies succeeded, want exactly 1", ok)
	}
}

// TestApply_RAPPLY54_TheLockExcludesEngineAndManager: whoever holds the apply lock (the CLI's in-process engine, the daemon) keeps the other out.
func TestApply_RAPPLY54_TheLockExcludesEngineAndManager(t *testing.T) {
	m, fsys, run, _ := newMgr(t)
	release, err := fsys.Lock(LockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	var busy *BusyError
	if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "doc", nil, 0); !errors.As(err, &busy) {
		t.Errorf("Manager.Apply with the lock held: %v", err)
	}
	opt := DefaultOptions()
	opt.ManagePackages, opt.ManageResolvConf = false, false
	if _, err := New(opt, fsys, run, Input{Plan: mgrPlan("a")}, nil).Apply(context.Background()); !errors.As(err, &busy) {
		t.Errorf("Engine.Apply with the lock held: %v", err)
	}
	opt.Check = true // a check run changes nothing and needs no lock
	if _, err := New(opt, fsys, run, Input{Plan: mgrPlan("a")}, nil).Apply(context.Background()); errors.As(err, &busy) {
		t.Errorf("a check run was refused: %v", err)
	}
	release()
	if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "doc", nil, 0); err != nil {
		t.Errorf("Apply after the release: %v", err)
	}
	// the lock is released after the apply, so a CLI engine is refused by the pending apply's own rule, not by a stuck lock
	if r, err := fsys.Lock(LockPath, false); err != nil {
		t.Errorf("the lock stayed held after Apply: %v", err)
	} else {
		r()
	}
}

// failFS is a file system whose durable writes can be made to fail part-way (a power cut as far as the Manager can tell).
type failDurableFS struct {
	*MemFS
	failOn string
}

func (f failDurableFS) WriteDurable(p string, data []byte, mode uint32) error {
	if strings.HasSuffix(p, f.failOn) {
		return errors.New("injected: power cut")
	}
	return f.MemFS.WriteDurable(p, data, mode)
}

// TestPersist_RAPPLY55_AFailedWriteLeavesNoPendingWithoutItsSnapshot: the snapshot is written before the pending record, and a failure refuses the apply.
func TestPersist_RAPPLY55_AFailedWriteLeavesNoPendingWithoutItsSnapshot(t *testing.T) {
	for _, failOn := range []string{"snapshot.json", "pending.json"} {
		m, mem, _, _ := newMgr(t)
		m.FS = failDurableFS{mem, failOn}
		_, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "doc", nil, 0)
		if err == nil || !strings.Contains(err.Error(), "injected") {
			t.Fatalf("%s: %v", failOn, err)
		}
		if _, ok := mem.Content(StateDir + "/pending.json"); ok {
			t.Errorf("%s: a pending record without a complete state", failOn)
		}
		if mem.nodes["/etc/systemd/network/10-dmz-lan.network"] != nil {
			t.Errorf("%s: the engine ran after the state could not be written", failOn)
		}
		if m.Status() != nil {
			t.Errorf("%s: pending in memory", failOn)
		}
	}
}

// TestRecoverAtBoot_RAPPLY55_CorruptStateBlocksApplyNotTheDaemon: a truncated snapshot or pending file gives a block, an alert metric and a refusal, no error and no panic.
func TestRecoverAtBoot_RAPPLY55_CorruptStateBlocksApplyNotTheDaemon(t *testing.T) {
	for _, c := range []struct{ name, pending, snapshot string }{
		{"truncated snapshot", `{"id":"1","hash":"h"}`, `{"files":[{"pa`},
		{"missing snapshot", `{"id":"1","hash":"h"}`, ""},
		{"truncated pending", `{"id":"1","ha`, ""},
	} {
		m, fsys, _, _ := newMgr(t)
		fsys.Put(StateDir+"/pending.json", c.pending, 0o600)
		if c.snapshot != "" {
			fsys.Put(StateDir+"/snapshot.json", c.snapshot, 0o600)
		}
		if err := m.RecoverAtBoot(context.Background()); err != nil {
			t.Errorf("%s: boot recovery returned %v", c.name, err)
		}
		if m.Blocked() == "" {
			t.Errorf("%s: not blocked", c.name)
		}
		var be *BlockedError
		if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "doc", nil, 0); !errors.As(err, &be) {
			t.Errorf("%s: apply: %v", c.name, err)
		}
	}
	m, _, _, _ := newMgr(t) // no state at all: not blocked
	if err := m.RecoverAtBoot(context.Background()); err != nil || m.Blocked() != "" {
		t.Errorf("clean boot: %v %q", err, m.Blocked())
	}
}

// TestDiagnostics_RSEC38_OnlyTheNewestAreKept: the state directory keeps the newest KeepDiagnostics files.
func TestDiagnostics_RSEC38_OnlyTheNewestAreKept(t *testing.T) {
	m, fsys, run, _ := newMgr(t)
	for i := 0; i < 15; i++ {
		fsys.Put(StateDir+"/diagnostics-"+strconv.Itoa(1700000000000000000+i)+".txt", "old", 0o600)
	}
	m.diagnostics(context.Background(), "1800000000000000000")
	files, _ := fsys.Glob(StateDir + "/diagnostics-*.txt")
	if len(files) != KeepDiagnostics {
		t.Fatalf("%d files kept: %v", len(files), files)
	}
	if _, ok := fsys.Content(StateDir + "/diagnostics-1800000000000000000.txt"); !ok {
		t.Error("the newest file was removed")
	}
	if _, ok := fsys.Content(StateDir + "/diagnostics-1700000000000000000.txt"); ok {
		t.Error("the oldest file was kept")
	}
	for _, c := range run.Log {
		if strings.Contains(c, "sh -c") {
			t.Errorf("a shell ran a diagnostics command: %s", c)
		}
	}
}

// TestImpact_RAPPLY57 checks the classes themselves: the worst action decides, an unknown handler is not safe, an empty plan is none, and
// the class is part of the plan a client reads.
func TestImpact_RAPPLY57(t *testing.T) {
	for name, tc := range map[string]struct {
		cp   ChangePlan
		want string
	}{
		"empty":           {ChangePlan{}, ImpactNone},
		"only a daemon":   {ChangePlan{Handlers: []string{"daemon-reload"}}, ImpactNone},
		"a dhcp restart":  {ChangePlan{Handlers: []string{"restart kea"}}, ImpactControlPlane},
		"a ruleset":       {ChangePlan{Handlers: []string{"restart kea", "reload nftables"}}, ImpactFlows},
		"keepalived wins": {ChangePlan{Handlers: []string{"reload nftables", "reload keepalived"}}, ImpactRole},
		"unknown handler": {ChangePlan{Handlers: []string{"reload something-new"}}, ImpactFlows},
		"a unit stopped":  {ChangePlan{Services: []ServiceChange{{Name: "dnsdist.service", Action: "stop"}}}, ImpactFlows},
		"a unit started":  {ChangePlan{Services: []ServiceChange{{Name: "kea-dhcp4.service", Action: "start"}}}, ImpactControlPlane},
		"ha unit started": {ChangePlan{Services: []ServiceChange{{Name: "keepalived.service", Action: "enable"}}}, ImpactRole},
		"a link deleted":  {ChangePlan{Drops: []LinkDrop{{Name: "br0"}}}, ImpactFlows},
	} {
		if got := planImpact(&tc.cp); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	// every handler of R-APPLY-6 has a class of its own, so none is silently "unknown"
	for h := range plan.Handlers {
		if _, ok := handlerImpact[h]; !ok {
			t.Errorf("handler %q has no impact class", h)
		}
	}
	// the plan a client reads carries the class: a first plan starts systemd-networkd, which is control-plane
	m, _, _, _ := newMgr(t)
	if cp := m.Plan(context.Background(), Input{Plan: &plan.Plan{}}, "d"); cp.Impact != ImpactControlPlane {
		t.Errorf("plan impact %q: %+v %+v", cp.Impact, cp.Handlers, cp.Services)
	}
}

// hookRunner calls on before a command runs, so a test can act in the middle of a rollback.
type hookRunner struct {
	Runner
	on func(argv string)
}

func (h hookRunner) Run(ctx context.Context, c Cmd) Result {
	h.on(strings.Join(c.Argv, " "))
	return h.Runner.Run(ctx, c)
}

// TestConfirmDuringRollback_RAPPLY53_Report12: a confirm that arrives after the window has ended, while the rollback is putting the live state back, is refused:
// it would save a configuration that is no longer running (rig run 312: AP.rollback, the name was gone from DNS and the file had it).
func TestConfirmDuringRollback_RAPPLY53_Report12(t *testing.T) {
	m, fsys, _, clk := newMgr(t)
	fsys.Put("/etc/systemd/network/10-dmz-lan.network", "old", 0o644)
	in := Input{Plan: mgrPlan("new")}
	p, _, err := m.Apply(context.Background(), in, "d", nil, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var confirmErr error
	asked := false
	m.Run = hookRunner{Runner: m.Run, on: func(argv string) {
		if !asked && strings.HasPrefix(argv, "networkctl reload") {
			asked = true
			confirmErr = m.Confirm(context.Background(), p.ID)
		}
	}}
	clk.Advance(3 * time.Minute)
	if !asked {
		t.Fatal("the rollback never reached the reload: the test did not exercise the window")
	}
	if confirmErr == nil {
		t.Error("a confirm during the rollback was accepted")
	}
	if m.Status() != nil {
		t.Error("still pending after the rollback")
	}
	if m.Confirm(context.Background(), p.ID) == nil {
		t.Error("a confirm after the rollback was accepted")
	}
}
