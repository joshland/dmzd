// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// Rollback timer defaults and limits (Q-APPLY-1).
const (
	DefaultWindow = 5 * time.Minute
	MinWindow     = 1 * time.Minute
	MaxWindow     = 60 * time.Minute
)

// StateDir holds the pending apply and its snapshot, so that a reboot finds them (Q-APPLY-3).
const StateDir = "/var/lib/dmz/apply"

// outsideFiles are files the apply writes that are not in the plan (Q-APPLY-2): resolv.conf, the resolved drop-in, the bird.conf link.
var outsideFiles = []string{"/etc/resolv.conf", "/etc/systemd/resolved.conf.d/dmz-nostub.conf", "/etc/bird.conf", "/etc/bird/bird.conf"} // the second: BIRD's main file on Debian (R-APPLY-3)

// extraUnits are units the apply touches that may not be in the plan's service list.
var extraUnits = []string{"systemd-networkd.service", "nftables.service", "dmz-ha-guard.service", "systemd-resolved.service"}

// Pending is an apply that waits for its confirm (R-APPLY-52, R-APPLY-53).
type Pending struct {
	ID       string        `json:"id"`
	Hash     string        `json:"hash"`
	ArmedAt  time.Time     `json:"armed_at"`
	Deadline time.Time     `json:"deadline"`
	Window   time.Duration `json:"window"`
}

type fileSnap struct {
	Path    string   `json:"path"`
	Exists  bool     `json:"exists"`
	Content string   `json:"content,omitempty"` // base64
	Mode    uint32   `json:"mode,omitempty"`
	Owner   string   `json:"owner,omitempty"`
	Group   string   `json:"group,omitempty"`
	Link    string   `json:"link,omitempty"`
	Notify  []string `json:"notify,omitempty"`
}

type unitSnap struct {
	Name    string `json:"name"`
	Exists  bool   `json:"exists"`
	Enabled bool   `json:"enabled"`
	Active  bool   `json:"active"`
}

// Snapshot is the state before an apply (Q-APPLY-2): the files the formula owns and the ones it writes outside the plan, and the unit
// states. Generated keys are never part of it and never rolled back.
type Snapshot struct {
	Files []fileSnap `json:"files"`
	Units []unitSnap `json:"units"`
}

// Manager runs plans with the confirm protocol: plan, apply with a rollback timer, confirm. One apply may wait for its confirm at a time.
type Manager struct {
	Opt     Options
	FS      FS
	Run     Runner
	Clock   Clock
	Out     io.Writer
	Version string
	// Points takes a restore point with a reason (R-CLI-55); nil takes none. It must never fail the apply or the confirm.
	Points func(reason string)

	mu      sync.Mutex
	timer   Stopper
	pending *Pending
	blocked string // why the apply routes are refused (R-APPLY-55); empty when they are not
	rolling bool   // a rollback is running: Confirm is refused (report-12)
	input   *Input // the plan being applied, for the rollback's handlers
}

// NewManager prepares a manager. Call Load before use to pick up an apply that was pending.
func NewManager(opt Options, fs FS, run Runner, clock Clock, version string, out io.Writer) *Manager {
	if out == nil {
		out = io.Discard
	}
	return &Manager{Opt: opt, FS: fs, Run: run, Clock: clock, Out: out, Version: version}
}

func (m *Manager) pendingPath() string  { return StateDir + "/pending.json" }
func (m *Manager) snapshotPath() string { return StateDir + "/snapshot.json" }

// Status returns the apply that waits for its confirm, or nil.
func (m *Manager) Status() *Pending {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return nil
	}
	p := *m.pending
	return &p
}

// BlockedError is the refusal of an apply while the state of an earlier one is unreadable (R-APPLY-55).
type BlockedError struct{ Why string }

func (e *BlockedError) Error() string {
	return "apply is refused: " + e.Why + "; check the host, remove " + StateDir + "/pending.json and snapshot.json, and restart dmzd"
}

// SnapshotError is a snapshot that is missing or does not parse: the rollback it was for cannot happen.
type SnapshotError struct{ Err error }

func (e *SnapshotError) Error() string { return e.Err.Error() }
func (e *SnapshotError) Unwrap() error { return e.Err }

// Blocked returns why applies are refused after a corrupt state, or "" (R-APPLY-55).
func (m *Manager) Blocked() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.blocked
}

// Load reads a pending apply from disk (after a restart of dmzd).
func (m *Manager) Load() error {
	b, err := m.FS.ReadFile(m.pendingPath())
	if err != nil {
		if notExist(err) {
			return nil
		}
		return err
	}
	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("pending apply state is corrupt: %w", err)
	}
	m.mu.Lock()
	m.pending = &p
	m.mu.Unlock()
	return nil
}

// Plan computes the change plan for an input (R-APPLY-50). It changes nothing.
func (m *Manager) Plan(ctx context.Context, in Input, docDigest string) *ChangePlan {
	return Preview(ctx, m.Opt, m.FS, m.Run, in, docDigest, m.Version)
}

// StalePlanError is the refusal of R-APPLY-51: the host or the inputs changed since the plan was made.
type StalePlanError struct{ Why string }

func (e *StalePlanError) Error() string {
	return "the plan is stale, plan again: " + e.Why
}

// PendingError is the refusal of an apply while another one waits for its confirm (Q-APPLY-1 (4)).
type PendingError struct {
	ID      string
	Rolling bool // the confirm window has ended: the rollback is running (report-90)
}

func (e *PendingError) Error() string {
	if e.Rolling {
		return "an apply (" + e.ID + ") is rolling back: its confirm window ended and dmzd is putting the files, the addresses and the ruleset back, which can take a minute; " +
			"it is done when the daemon logs \"rolled back\" (journalctl -u dmzd), then apply again"
	}
	return "an apply is waiting for its confirm (" + e.ID + "); confirm it, or wait for the rollback"
}

// Apply applies the plan the client holds (R-APPLY-51, R-APPLY-52). expected is the plan the client saw; nil means "plan and apply now".
// The snapshot is taken, the rollback timer armed (window 0 = the default of 5 minutes; 1 to 60 minutes), then the engine runs. A failure
// collects diagnostics and rolls back at once. On success the apply waits for Confirm.
func (m *Manager) Apply(ctx context.Context, in Input, docDigest string, expected *ChangePlan, window time.Duration) (*Pending, *Report, error) {
	if window == 0 {
		window = DefaultWindow
	}
	if window < MinWindow || window > MaxWindow {
		return nil, nil, fmt.Errorf("the rollback window must be 1 to 60 minutes")
	}
	// R-APPLY-54: the lock is taken before the pending check and held to the end of the engine run, so two applies (two API calls, or the
	// API and the CLI) never interleave; the loser gets *BusyError, or *PendingError once the winner waits for its confirm.
	release, err := m.FS.Lock(LockPath, false)
	if err != nil {
		var busy *BusyError
		m.mu.Lock()
		p, rolling := m.pending, m.rolling
		m.mu.Unlock()
		if errors.As(err, &busy) && p != nil && rolling { // report-90: the rollback holds the lock; say that, not "another apply is running"
			return nil, nil, &PendingError{ID: p.ID, Rolling: true}
		}
		return nil, nil, err
	}
	defer release()
	m.mu.Lock()
	if m.blocked != "" {
		why := m.blocked
		m.mu.Unlock()
		return nil, nil, &BlockedError{why}
	}
	if m.pending != nil {
		id, ended := m.pending.ID, !m.pending.Deadline.IsZero() && !m.Clock.Now().Before(m.pending.Deadline)
		m.mu.Unlock()
		return nil, nil, &PendingError{ID: id, Rolling: ended} // past its deadline the rollback is about to run (or waits for the lock)
	}
	m.mu.Unlock()

	fresh := m.Plan(ctx, in, docDigest)
	if expected != nil && expected.Hash != fresh.Hash {
		return nil, nil, &StalePlanError{fresh.Why(expected)}
	}
	if fresh.Error != "" {
		return nil, nil, fmt.Errorf("%s", fresh.Error)
	}

	if m.Points != nil { // R-CLI-55: the point before the apply
		m.Points("apply")
	}
	snap, err := m.snapshot(ctx, in)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot take the snapshot: %w", err)
	}
	now := m.Clock.Now()
	p := &Pending{ID: fmt.Sprintf("%d", now.UnixNano()), Hash: fresh.Hash, ArmedAt: now, Deadline: now.Add(window), Window: window}
	if err := m.persist(p, snap); err != nil {
		return nil, nil, fmt.Errorf("cannot record the pending apply: %w", err)
	}
	m.mu.Lock()
	m.pending, m.input = p, &in
	m.timer = m.Clock.AfterFunc(window, func() { _ = m.expire(p.ID) })
	m.mu.Unlock()

	e := New(m.Opt, m.FS, m.Run, in, m.Out)
	e.LockHeld = true
	rep, err := e.Apply(ctx)
	if err != nil {
		m.diagnostics(ctx, p.ID)
		if rerr := m.rollback(ctx, "the apply failed: "+err.Error()); rerr != nil {
			return nil, rep, fmt.Errorf("%w; the rollback failed too: %v", err, rerr)
		}
		return nil, rep, err
	}
	return p, rep, nil
}

// Confirm cancels the rollback timer and drops the snapshot (R-APPLY-53). id must be the pending apply's.
func (m *Manager) Confirm(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return fmt.Errorf("no apply is waiting for a confirm")
	}
	if m.rolling { // the window ended: the live state is being put back, so a confirm would save a configuration that is no longer running (report-12)
		return fmt.Errorf("the confirm window ended and the apply is rolling back")
	}
	if m.pending.ID != id {
		return fmt.Errorf("apply %s is not the pending one (%s)", id, m.pending.ID)
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pending, m.input = nil, nil
	_ = m.FS.Remove(m.pendingPath())
	_ = m.FS.Remove(m.snapshotPath())
	// R-CLI-61: the confirmed apply is recorded (time and the hash of gateway.yml); a failure here never fails the confirm
	if b, err := m.configDocument(); err == nil {
		_ = m.FS.MkdirAll("/var/lib/dmz")
		_ = m.FS.WriteFile(applied.File, applied.Encode(b, m.Clock.Now()), 0o644)
		if j, err := applied.EncodeJSON(b); err == nil { // R-CFG-57
			_ = m.FS.WriteFile(applied.JSONFile, j, 0o644)
		}
	}
	if m.Points != nil { // R-CLI-55: a confirmed state is the last good
		m.Points("confirm")
	}
	return nil
}

// expire is the timer: an unconfirmed apply rolls back (R-APPLY-53).
func (m *Manager) expire(id string) error {
	m.mu.Lock()
	cur := m.pending
	m.mu.Unlock()
	if cur == nil || cur.ID != id {
		return nil
	}
	release, err := m.FS.Lock(LockPath, true) // a CLI apply that is running finishes first (R-APPLY-54)
	if err != nil {
		return err
	}
	defer release()
	ctx := context.Background()
	m.diagnostics(ctx, id)
	return m.rollback(ctx, "the apply was not confirmed in time")
}

// RecoverAtBoot rolls back an apply that was pending when the box went down (Q-APPLY-3). Call it once at start.
//
// An unreadable pending record or snapshot (R-APPLY-55) is not an error that stops the daemon: it is logged, the apply routes are refused
// (BlockedError, metric dmz_apply_state_corrupt, alert AL-APPLY-2) and the rest of dmzd runs, so a box that lost power in the middle of an
// apply does not crash-loop.
func (m *Manager) RecoverAtBoot(ctx context.Context) error {
	if err := m.Load(); err != nil {
		m.block(err.Error())
		return nil
	}
	m.mu.Lock()
	p := m.pending
	m.mu.Unlock()
	if p == nil {
		return nil
	}
	release, err := m.FS.Lock(LockPath, true)
	if err != nil {
		return err
	}
	defer release()
	m.diagnostics(ctx, p.ID)
	err = m.rollback(ctx, "the box restarted before the apply was confirmed")
	var se *SnapshotError
	if errors.As(err, &se) {
		m.block(err.Error())
		return nil
	}
	if err != nil {
		// report-88: the rollback has cleared its state; a handler that failed while putting the box back is said, and the daemon starts. Stopping here
		// would only restart it, and the box needs its API to be repaired.
		fmt.Fprintf(m.Out, "dmzd: boot recovery: the rollback of the unconfirmed apply did not finish cleanly: %v\n", err)
	}
	return nil
}

func (m *Manager) block(why string) {
	fmt.Fprintf(m.Out, "dmzd: the apply state is unusable, applies are refused: %s\n", why)
	m.mu.Lock()
	m.blocked = why
	m.mu.Unlock()
}

func (m *Manager) persist(p *Pending, s *Snapshot) error {
	if err := m.FS.MkdirMode(StateDir, 0o700); err != nil {
		return err
	}
	sb, err := json.Marshal(s)
	if err != nil {
		return err
	}
	// R-APPLY-55: the snapshot first, durably, then the pending record; a crash between the two leaves a snapshot nothing refers to, never a pending
	// apply without its snapshot
	if err := m.FS.WriteDurable(m.snapshotPath(), sb, 0o600); err != nil {
		return err
	}
	pb, _ := json.Marshal(p)
	return m.FS.WriteDurable(m.pendingPath(), pb, 0o600)
}

// snapshotPaths are the files the snapshot covers: the plan's files, everything an owned glob matches, and the files written outside the plan.
func (m *Manager) snapshotPaths(in Input) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, f := range in.Plan.Files {
		add(f.Path)
	}
	globs := append(in.Plan.AllOwned(), "/etc/systemd/system/dmz-vpn@.service")
	for _, g := range globs {
		ms, _ := m.FS.Glob(g)
		for _, p := range ms {
			if !strings.HasSuffix(p, "~") {
				add(p)
			}
		}
	}
	for _, p := range outsideFiles {
		add(p)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) snapshot(ctx context.Context, in Input) (*Snapshot, error) {
	notify := map[string][]string{}
	for _, f := range in.Plan.Files {
		notify[f.Path] = f.Notify
	}
	s := &Snapshot{}
	for _, p := range m.snapshotPaths(in) {
		fi, err := m.FS.Lstat(p)
		if err != nil {
			if notExist(err) {
				s.Files = append(s.Files, fileSnap{Path: p, Notify: notify[p]})
				continue
			}
			return nil, err
		}
		fs := fileSnap{Path: p, Exists: true, Mode: fi.Mode, Owner: fi.Owner, Group: fi.Group, Notify: notify[p]}
		if fi.IsLink {
			fs.Link = fi.LinkTarget
		} else if !fi.IsDir {
			b, err := m.FS.ReadFile(p)
			if err != nil {
				return nil, err
			}
			fs.Content = base64.StdEncoding.EncodeToString(b)
		}
		s.Files = append(s.Files, fs)
	}
	names := map[string]bool{}
	var units []string
	for _, sv := range in.Plan.Services {
		if !names[sv.Name] {
			names[sv.Name] = true
			units = append(units, sv.Name)
		}
	}
	for _, u := range extraUnits {
		if !names[u] {
			names[u] = true
			units = append(units, u)
		}
	}
	if m.Opt.ManageServices {
		e := New(m.Opt, m.FS, m.Run, in, nil)
		for _, u := range units {
			en, ex := e.unitEnabled(ctx, u)
			s.Units = append(s.Units, unitSnap{Name: u, Exists: ex, Enabled: en, Active: ex && e.unitActive(ctx, u)})
		}
	}
	return s, nil
}

// diagnostics collects what is needed to understand a failure before the rollback destroys it (R-APPLY-52).
func (m *Manager) diagnostics(ctx context.Context, id string) {
	var b strings.Builder
	for _, c := range []string{"journalctl -n 80 --no-pager", "nft list ruleset", "ip -br addr", "ip route", "ip -6 route", "systemctl --failed --no-pager"} {
		r := m.Run.Run(ctx, Cmd{Argv: strings.Fields(c)}) // an argument list, no shell (R-SEC-38)
		fmt.Fprintf(&b, "$ %s\n%s%s\n", c, r.Stdout, r.Stderr)
	}
	_ = m.FS.MkdirMode(StateDir, 0o700)
	_ = m.FS.WriteFile(StateDir+"/diagnostics-"+id+".txt", []byte(b.String()), 0o600)
	m.pruneDiagnostics()
}

// KeepDiagnostics is how many diagnostics files stay in the state directory (R-SEC-38): the newest ones.
const KeepDiagnostics = 10

// pruneDiagnostics removes all but the newest KeepDiagnostics files. The ids are Unix nanoseconds, so the name order is the time order.
func (m *Manager) pruneDiagnostics() {
	files, err := m.FS.Glob(StateDir + "/diagnostics-*.txt")
	if err != nil || len(files) <= KeepDiagnostics {
		return
	}
	sort.Strings(files)
	for _, f := range files[:len(files)-KeepDiagnostics] {
		_ = m.FS.Remove(f)
	}
}

// Rollback restores the snapshot of the pending apply now.
func (m *Manager) Rollback(ctx context.Context, reason string) error {
	release, err := m.FS.Lock(LockPath, false)
	if err != nil {
		return err
	}
	defer release()
	return m.rollback(ctx, reason)
}

func (m *Manager) rollback(ctx context.Context, reason string) error {
	m.mu.Lock()
	m.rolling = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.rolling = false
		m.mu.Unlock()
	}()
	b, err := m.FS.ReadFile(m.snapshotPath())
	if err != nil {
		return &SnapshotError{fmt.Errorf("no snapshot to roll back to: %w", err)}
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return &SnapshotError{fmt.Errorf("the snapshot is corrupt: %w", err)}
	}
	fmt.Fprintf(m.Out, "rolling back: %s\n", reason)
	fmt.Fprintf(m.Out, "the rollback is not done until the line \"rolled back\" follows; a new apply is refused until then\n")
	notify := map[string]bool{}
	var vpns []string
	var errs []string
	// R-APPLY-53, report-90: the engine adds files to its plan after the snapshot (the unused-NIC files of R-NET-13, written for NICs it finds then); a
	// file of that glob that the snapshot does not hold did not exist before the apply and goes
	files := append([]fileSnap(nil), s.Files...)
	inSnap := map[string]bool{}
	for _, f := range s.Files {
		inSnap[f.Path] = true
	}
	if ms, _ := m.FS.Glob(unusedGlob); len(ms) > 0 {
		sort.Strings(ms)
		for _, p := range ms {
			if !inSnap[p] && !strings.HasSuffix(p, "~") {
				files = append(files, fileSnap{Path: p})
			}
		}
	}
	var gave []linkAddr // the static addresses that the .network files being removed gave their links
	for _, f := range files {
		if !f.Exists && strings.HasPrefix(f.Path, "/etc/systemd/network/") && strings.HasSuffix(f.Path, ".network") {
			if b, err := m.FS.ReadFile(f.Path); err == nil {
				gave = append(gave, networkAddresses(string(b))...)
			}
		}
		changed, err := m.restoreFile(f)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if changed {
			for _, n := range f.Notify {
				if ns, ok := strings.CutPrefix(n, "vpn:"); ok {
					vpns = append(vpns, ns)
					notify["reload vpn namespaces"] = true
					continue
				}
				notify[n] = true
			}
			switch {
			case strings.HasPrefix(f.Path, "/etc/systemd/network/"):
				notify["reload networkd"] = true
			case strings.HasPrefix(f.Path, "/etc/sysctl.d/"):
				notify["reload sysctl"] = true
			}
			notify["daemon-reload"] = true
		}
	}
	// reload what the restored files drive, then the unit states
	if _, err := m.FS.Lstat("/etc/sysctl.d/90-dmz.conf"); err != nil {
		delete(notify, "reload sysctl") // report-88: the rollback removed the file the handler reads (sysctl -p on it fails); nothing to load
	}
	for h := range notify { // a handler of a dmzd unit whose file the rollback removed has nothing to restart (bed run, 2026-12-02: "rolled back, with errors": dmz-nic-tune)
		if _, unit, ok := strings.Cut(h, " dmz-"); ok && (strings.HasPrefix(h, "restart ") || strings.HasPrefix(h, "reload ")) {
			unit = "dmz-" + unit + ".service"
			_, e1 := m.FS.Lstat("/etc/systemd/system/" + unit)
			_, e2 := m.FS.Lstat("/usr/lib/systemd/system/" + unit)
			if e1 != nil && e2 != nil {
				delete(notify, h)
			}
		}
	}
	idle := map[string]bool{} // units that were not running before the apply: their package came with the apply, or the box had it stopped
	for _, u := range s.Units {
		if !u.Exists || !u.Active {
			idle[u.Name] = true
		}
	}
	// report-88: no restart of a service whose configuration the rollback removed with its first apply (bed: "restart kea"). report-123: nor of
	// one the box had installed and stopped (Fedora's keepalived with its sample keepalived.conf, run 1515): the restart starts what was not
	// running and fails on the restored sample; restoreUnit puts it back stopped.
	for h, unit := range rollbackHandlerUnits {
		unit = m.family().Unit(unit) // R-APPLY-3
		if idle[unit] {
			delete(notify, h)
		}
	}
	noRuleset := false
	if _, err := m.FS.Lstat("/etc/nftables.conf"); err != nil {
		delete(notify, "reload nftables") // the first apply created it; there is nothing to load back
		noRuleset = true
	}
	// report-87 on Fedora (rig-fed-1a, runs 1103 to 1170): the distribution ships /etc/nftables.conf, so its absence says nothing. The restored
	// state has no dmzd ruleset when dmzd's own file is gone, and then the table the apply loaded must go too.
	if _, err := m.FS.Lstat("/etc/dmz/nftables.nft"); err != nil {
		noRuleset = true
	}
	re := New(m.Opt, m.FS, m.Run, Input{Plan: &plan.Plan{}}, m.Out)
	re.notified = notify
	for _, ns := range vpns {
		re.addVPN(ns)
	}
	if err := re.flush(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	if m.Opt.ManageServices && !m.Opt.Check {
		// networkd keeps the address of a link whose .network file went away; take off the ones the removed files gave, and no other
		still := m.configuredAddresses() // an address that a .network file still on disk gives (the owner's, or the restored one) is not taken off
		for _, g := range gave {
			if still[g.Addr] {
				continue
			}
			if r := re.run(ctx, "ip", "addr", "del", g.Addr, "dev", g.Dev); r.OK() {
				fmt.Fprintf(m.Out, "rollback: removed %s from %s (the address came from a file of the rolled-back apply)\n", g.Addr, g.Dev)
			}
		}
	}
	if noRuleset && m.Opt.ManageServices && !m.Opt.Check {
		// R-APPLY-53, report-87: the snapshot had no ruleset file, so the box had no dmz table; the one the apply loaded would keep filtering with
		// nothing describing it. A table that is not there is not an error.
		re.run(ctx, "nft", "delete", "table", "inet", "dmz")
	}
	if m.Opt.ManageServices && !m.Opt.Check {
		for _, u := range s.Units {
			if err := re.restoreUnit(ctx, u); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	m.mu.Lock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pending, m.input = nil, nil
	m.mu.Unlock()
	_ = m.FS.Remove(m.pendingPath())
	_ = m.FS.Remove(m.snapshotPath())
	if len(errs) > 0 {
		fmt.Fprintf(m.Out, "rolled back, with errors: %s\n", strings.Join(errs, "; "))
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	fmt.Fprintf(m.Out, "rolled back\n")
	return nil
}

// configuredAddresses is every static Address= of the .network files on disk, whatever link they match.
func (m *Manager) configuredAddresses() map[string]bool {
	out := map[string]bool{}
	files, _ := m.FS.Glob("/etc/systemd/network/*.network")
	for _, f := range files {
		b, err := m.FS.ReadFile(f)
		if err != nil {
			continue
		}
		_, addrs := parseNetwork(string(b))
		for _, a := range addrs {
			out[a] = true
		}
	}
	return out
}

// linkAddr is a static address that a .network file gives the link its [Match] names.
type linkAddr struct{ Dev, Addr string }

// networkAddresses reads the static addresses (Address= of [Network] or [Address]) of a .network file whose [Match] names its link by Name=. A file that
// matches by MAC or by a pattern gives none: the link cannot be named without a lookup, and a wrong guess would touch another link.
func networkAddresses(content string) []linkAddr {
	names, addrs := parseNetwork(content)
	if len(names) != 1 { // one named link only
		return nil
	}
	var out []linkAddr
	for _, a := range addrs {
		out = append(out, linkAddr{Dev: names[0], Addr: a})
	}
	return out
}

func parseNetwork(content string) (names, addrs []string) {
	sec := ""
	for _, ln := range strings.Split(content, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "[") {
			sec = ln
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case sec == "[Match]" && k == "Name":
			for _, n := range strings.Fields(v) {
				if !strings.ContainsAny(n, "*?[]!") {
					names = append(names, n)
				}
			}
		case (sec == "[Network]" || sec == "[Address]") && k == "Address" && strings.Contains(v, "/"):
			addrs = append(addrs, v)
		}
	}
	return names, addrs
}

// restoreFile puts one file back as the snapshot had it; it reports whether anything changed.
func (m *Manager) restoreFile(f fileSnap) (bool, error) {
	cur, lerr := m.FS.Lstat(f.Path)
	if !f.Exists {
		if lerr != nil {
			return false, nil
		}
		if err := m.FS.Remove(f.Path); err != nil {
			return false, err
		}
		return true, nil
	}
	if f.Link != "" {
		if lerr == nil && cur.IsLink && cur.LinkTarget == f.Link {
			return false, nil
		}
		if lerr == nil {
			_ = m.FS.Remove(f.Path)
		}
		return true, m.FS.Symlink(f.Link, f.Path)
	}
	want, err := base64.StdEncoding.DecodeString(f.Content)
	if err != nil {
		return false, err
	}
	if lerr == nil && !cur.IsLink {
		have, _ := m.FS.ReadFile(f.Path)
		if string(have) == string(want) && cur.Mode == f.Mode && cur.Owner == f.Owner && cur.Group == f.Group {
			return false, nil
		}
	}
	if lerr == nil && cur.IsLink {
		_ = m.FS.Remove(f.Path)
	}
	if err := m.FS.MkdirAll(path.Dir(f.Path)); err != nil {
		return false, err
	}
	if err := m.FS.WriteFile(f.Path, want, f.Mode); err != nil {
		return false, err
	}
	if m.Opt.SetOwner {
		_ = m.FS.Chown(f.Path, f.Owner, f.Group)
	}
	return true, nil
}

// rollbackHandlerUnits are the handlers that act on a package's service: the unit they name.
var rollbackHandlerUnits = map[string]string{
	"restart kea": "kea-dhcp4.service", "restart knot-resolver": "knot-resolver.service", "restart dnsdist": "dnsdist.service", "reload dnsdist": "dnsdist.service",
	"reload bird": "bird.service", "restart chrony": "chronyd.service", "restart keepalived": "keepalived.service", "reload keepalived": "keepalived.service",
	"restart conntrackd": "conntrackd.service", "restart vector": "vector.service", "reload publish": "dmz-publish.service", "restart publish": "dmz-publish.service",
}

// restoreUnit puts a unit back as it was: enabled or disabled, running or stopped. A unit that did not exist (its package came with the apply) is
// put back as a unit that is not enabled and not running; one that still does not exist is left alone.
func (e *Engine) restoreUnit(ctx context.Context, u unitSnap) error {
	en, ex := e.unitEnabled(ctx, u.Name)
	if !ex {
		return nil
	}
	if !u.Exists { // the apply installed its package: before it the unit was neither enabled nor running, and its configuration is gone now (report-88)
		u.Enabled, u.Active = false, false
	}
	if en != u.Enabled {
		verb := "disable"
		if u.Enabled {
			verb = "enable"
		}
		if r := e.run(ctx, "systemctl", verb, u.Name); !r.OK() {
			return fmt.Errorf("systemctl %s %s: %s", verb, u.Name, strings.TrimSpace(r.Stderr))
		}
	}
	act := e.unitActive(ctx, u.Name)
	switch {
	case u.Active && !act:
		if r := e.run(ctx, "systemctl", "start", u.Name); !r.OK() {
			return fmt.Errorf("systemctl start %s: %s", u.Name, strings.TrimSpace(r.Stderr))
		}
	case !u.Active && act:
		if r := e.run(ctx, "systemctl", "stop", u.Name); !r.OK() {
			return fmt.Errorf("systemctl stop %s: %s", u.Name, strings.TrimSpace(r.Stderr))
		}
	}
	return nil
}

// configDocument is the configuration in force as one document (R-CFG-59): node.yml and dmzd.yml merged when node.yml exists, else gateway.yml.
func (m *Manager) configDocument() ([]byte, error) {
	if nb, err := m.FS.ReadFile("/etc/dmz/" + config.NodeFile); err == nil {
		sb, err := m.FS.ReadFile("/etc/dmz/" + config.MainFile)
		if err != nil {
			return nil, err
		}
		return config.Merge(nb, sb)
	}
	return m.FS.ReadFile("/etc/dmz/" + config.LegacyFile)
}

// family is the distribution family of the rollback, as the engine's (R-APPLY-3).
func (m *Manager) family() *distro.Family {
	if f := distro.ByOSFamily(m.Opt.OSFamily); f != nil {
		return f
	}
	return distro.Arch
}
