// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-CLI-54: the takeover runs as a transient systemd unit, so a dropped ssh session does not stop it, and leaves a status file and a log.
const (
	RunUnit    = "dmz-takeover-run"
	StatusFile = "/var/lib/dmz/takeover-status.json"
	LogDir     = "/var/log/dmz"
	// InlineEnv set to anything makes the takeover run in the calling process (tests, a harness that has no systemd-run); the transient unit itself
	// runs `host takeover --internal-run`, which is the same code.
	InlineEnv = "DMZ_TAKEOVER_INLINE"
)

// Takeover states of the status file.
const (
	StRunning    = "running"
	StDone       = "done"
	StFailed     = "failed"
	StRolledBack = "rolled-back"
	StConfirmed  = "confirmed" // R-CLI-54: set by `host confirm`
)

// Status is /var/lib/dmz/takeover-status.json (R-CLI-54). The rollback script rewrites its state to rolled-back whoever starts it (statusRolledBack),
// `host confirm` sets confirmed; `host status` also says whether the timer still runs.
type Status struct {
	State           string   `json:"state"`
	Started         string   `json:"started"`
	Finished        string   `json:"finished,omitempty"`
	Addresses       []string `json:"addresses"`
	ConfirmDeadline string   `json:"confirm_deadline,omitempty"`
	Log             string   `json:"log"`
}

// Test seams: how long the foreground command waits for the unit, how often it looks, and the path of dmzctl itself.
var (
	waitMax   = 15 * time.Minute
	pollEvery = time.Second
	tailWait  = 2 * time.Minute // after the final state, how long the unit may still run (provisioning) before its log is printed
	selfPath  = func() string {
		if p, err := os.Executable(); err == nil {
			return p
		}
		return "dmzctl"
	}
)

func readStatus(c *cli.Ctx) (*Status, error) {
	b, err := os.ReadFile(c.RP(StatusFile))
	if err != nil {
		return nil, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", StatusFile, err)
	}
	return &s, nil
}

func writeStatus(c *cli.Ctx, s *Status) error {
	p := c.RP(StatusFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// setStatusState rewrites the state of an existing status file (R-CLI-54); no file, no change.
func setStatusState(c *cli.Ctx, state string) {
	s, err := readStatus(c)
	if err != nil {
		return
	}
	s.State, s.Finished = state, c.Now().Format(time.RFC3339)
	_ = writeStatus(c, s)
}

// statusRolledBack is the last part of the rollback script (R-CLI-54): whoever starts the script (the dead-man timer, `host rollback`, the failed-step
// path), the status file says rolled-back and when. Plain sh and sed, no jq; no file, no change.
const statusRolledBack = `STATUS=` + StatusFile + `
if [ -f "$STATUS" ]; then
  NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  sed -i -e 's/"state": *"[a-z-]*"/"state": "rolled-back"/' -e "s/\"finished\": *\"[^\"]*\"/\"finished\": \"$NOW\"/" "$STATUS" 2>/dev/null
  grep -q '"finished"' "$STATUS" 2>/dev/null || sed -i "s/\"state\": \"rolled-back\",/&\n  \"finished\": \"$NOW\",/" "$STATUS" 2>/dev/null
fi
`

// ConfigAddresses are the addresses the config gives this box (what the takeover changes).
func ConfigAddresses(m *model.Model) []string {
	var out []string
	add := func(i *model.Iface) {
		if i != nil {
			out = append(out, i.String())
		}
	}
	if m == nil {
		return out
	}
	add(m.Wan.Addr)
	for _, s := range m.Wan.Secondary {
		add(&s)
	}
	for _, l := range m.Lans {
		add(l.Addr)
		for _, s := range l.Secondary {
			add(&s)
		}
	}
	if m.Ha != nil {
		add(m.Ha.VipWan)
		add(&m.Ha.VipLan)
	}
	return out
}

func sshWarning(c *cli.Ctx) string {
	if c.Env("SSH_CONNECTION") == "" {
		return ""
	}
	return "WARNING: you are connected over ssh. The takeover changes the box's addresses and this connection will be lost.\n" +
		"It keeps running without you (a systemd unit). Unless `dmzctl host confirm` comes from a working session, the box returns to its previous\n" +
		"state when the window ends. Reconnect on the new address and read the result with:  dmzctl host status\n"
}

// detach starts the takeover as the transient unit and waits for it (R-CLI-54). It returns what the command returns.
func detach(c *cli.Ctx, a *cli.Args, path string, window int, m *model.Model) int {
	if unit(c, "is-active", RunUnit+".service") == "active" {
		return c.Failf("a takeover is already running (dmzctl host status)")
	}
	now := c.Now()
	log := c.RP(LogDir + "/takeover-" + now.Format("20060102-150405") + ".log")
	if err := os.MkdirAll(filepath.Dir(log), 0o755); err != nil {
		return c.Fail(err)
	}
	st := &Status{State: StRunning, Started: now.Format(time.RFC3339), Addresses: ConfigAddresses(m), Log: log,
		ConfirmDeadline: now.Add(time.Duration(window) * time.Minute).Format(time.RFC3339)}
	if err := writeStatus(c, st); err != nil {
		return c.Fail(err)
	}
	if w := sshWarning(c); w != "" {
		fmt.Fprint(c.Stderr, w)
	}
	argv := []string{"systemd-run", "--unit=" + RunUnit, "--collect", "--property=StandardOutput=append:" + log, "--property=StandardError=append:" + log}
	if a.Bool("auto-confirm") { // R-CLI-71: the unit's own run is journaled
		argv = append(argv, "--setenv=DMZ_JOURNAL=1")
	}
	argv = append(argv, selfPath(), "-c", path, "host", "takeover", "--internal-run", "--window", fmt.Sprint(window))
	if a.Bool("auto-confirm") {
		argv = append(argv, "--auto-confirm")
	}
	for _, k := range a.List("keep") {
		argv = append(argv, "--keep", k)
	}
	if a.Bool("rename") {
		argv = append(argv, "--rename-links")
	}
	if r := c.ExecRaw(15*time.Second, applyCmd(argv...)); r.Err != nil {
		st.State, st.Finished = StFailed, c.Now().Format(time.RFC3339)
		_ = writeStatus(c, st)
		return c.Failf("cannot start the takeover unit, nothing was changed: %v", r.Err)
	}
	deadline := time.Now().Add(waitMax)
	gone := 0 // consecutive polls on which the unit was seen ended
	for {
		cur, err := readStatus(c)
		if err == nil && cur.State != StRunning {
			// R-CLI-71: the confirm writes "confirmed" before the auto-confirm prints its last lines and starts provisioning (local KVM test
			// 2026-11-22: the console never saw the webbs URL); the log is complete only when the unit has ended
			for end := time.Now().Add(tailWait); time.Now().Before(end) && unit(c, "is-active", RunUnit+".service") == "active"; {
				time.Sleep(pollEvery)
			}
			return finish(c, cur)
		}
		// R-CLI-54: only a unit that systemd reports ended ("inactive", "failed"), on two polls in a row, counts as ended. A systemctl that
		// timed out or answered "activating"/"reloading" during the run's own daemon-reloads once made this mark a takeover failed that then
		// went on and confirmed (local KVM bed V2, 2026-11-27). The status file is read again first: the run may have just written its result.
		if err == nil && unitEnded(unit(c, "is-active", RunUnit+".service")) {
			gone++
		} else {
			gone = 0
		}
		if gone >= 2 {
			if again, err2 := readStatus(c); err2 == nil && again.State != StRunning {
				continue
			}
			cur.State, cur.Finished = StFailed, c.Now().Format(time.RFC3339)
			_ = writeStatus(c, cur)
			fmt.Fprintf(c.Stderr, "the takeover unit ended without a result; log: %s\n", cur.Log)
			return 1
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(c.Stderr, "the takeover is still running; it does not depend on this session. dmzctl host status\n")
			return 1
		}
		time.Sleep(pollEvery)
	}
}

// unitEnded: systemd says the unit is no longer there or has stopped. An empty answer (systemctl timed out) or a transitional state is not an end.
func unitEnded(state string) bool {
	return state == "inactive" || state == "failed"
}

// finish prints the unit's log as the in-process takeover would have, and returns 0 only for done.
func finish(c *cli.Ctx, s *Status) int {
	b, _ := os.ReadFile(s.Log)
	if s.State == StDone || s.State == StConfirmed {
		c.Printf("%s", b)
		return 0
	}
	fmt.Fprintf(c.Stderr, "%s", b)
	return 1
}

// PrintStatus is `dmzctl host status` and `dmzctl bootstrap --status` (R-CLI-54).
func PrintStatus(c *cli.Ctx) int {
	s, err := readStatus(c)
	if err != nil {
		c.Println("no takeover has run on this box (no " + StatusFile + ")")
		return 0
	}
	_, pending := Managed(c)
	t := [][]string{{"state", s.State}, {"started", s.Started}}
	if s.Finished != "" {
		t = append(t, []string{"finished", s.Finished})
	}
	t = append(t, []string{"addresses", strings.Join(s.Addresses, ", ")}, []string{"confirm by", s.ConfirmDeadline}, []string{"log", s.Log})
	c.Printf("%s", cli.Table(append([][]string{{"TAKEOVER", ""}}, t...)))
	switch s.State {
	case StRolledBack:
		c.Println("\nthe takeover was rolled back (the dead-man timer, `dmzctl host rollback` or a failed step): the previous network management is restored")
	case StConfirmed:
		c.Println("\nthe takeover was confirmed: dmzd manages the interfaces")
	}
	if pending {
		c.Println("\nwaiting for `dmzctl host confirm`: the dead-man timer is running")
	}
	return 0
}

func runStatus(c *cli.Ctx, _ *cli.Args) int { return PrintStatus(c) }
