// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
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
var outsideFiles = []string{"/etc/resolv.conf", "/etc/systemd/resolved.conf.d/dmz-nostub.conf", "/etc/bird.conf"}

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
type PendingError struct{ ID string }

func (e *PendingError) Error() string {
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
		id := m.pending.ID
		m.mu.Unlock()
		return nil, nil, &PendingError{id}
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
	if b, err := m.FS.ReadFile("/etc/dmz/gateway.yml"); err == nil {
		_ = m.FS.MkdirAll("/var/lib/dmz")
		_ = m.FS.WriteFile(applied.File, applied.Encode(b, m.Clock.Now()), 0o644)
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
	notify := map[string]bool{}
	var vpns []string
	var errs []string
	for _, f := range s.Files {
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
	noRuleset := false
	if _, err := m.FS.Lstat("/etc/nftables.conf"); err != nil {
		delete(notify, "reload nftables") // the first apply created it; there is nothing to load back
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
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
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

// restoreUnit puts a unit back as it was: enabled or disabled, running or stopped. A unit that did not exist is left alone.
func (e *Engine) restoreUnit(ctx context.Context, u unitSnap) error {
	if !u.Exists {
		return nil
	}
	en, ex := e.unitEnabled(ctx, u.Name)
	if !ex {
		return nil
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
