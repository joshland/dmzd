// SPDX-License-Identifier: GPL-2.0-only

// Package installer is `dmzctl installer` and `dmzctl probe` (R-SEC-44, Q-WEB-8): the two temporary logins of a bare box. `installer` is the console-only
// account that runs the installer dialog with a fixed sudoers list; `probe` is the ssh key login whose forced command prints the facts of
// R-WEB-58. Both are removed by `disable` and by a transient timer; the doctor reports them while they exist (R-DOC-7).
package installer

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// group is the registered `installer` command group; AddSub lets the dialog package (which imports this one) add its `dialog` subcommand.
var group = Spec()

// AddSub adds a subcommand to the `installer` group (used by internal/ctl/installerdialog).
func AddSub(s *cli.Spec) { group.Subs = append(group.Subs, s) }

func init() {
	cli.Register(group)
	cli.Register(ProbeSpec())
}

// Account names, paths and limits. The files are written below DMZ_ROOT.
const (
	InstallerUser = "installer"
	ProbeUser     = "probe"

	// DefaultPassword is the documented default of the installer account (Q-WEB-8). It is passed to chpasswd on stdin and written nowhere else.
	DefaultPassword = "dmzd"

	InstallerShell  = "/usr/lib/dmz/installer-shell" // the login shell of `installer`: runs `dmzctl installer shell`
	SudoersFile     = "/etc/sudoers.d/dmz-installer"
	InstallerSshd   = "/etc/ssh/sshd_config.d/dmz-installer.conf"
	InstallerTimer  = "dmz-installer-expire"
	InstallerStaged = "/var/lib/dmz/installer/gateway.yml" // where the dialog writes the bootstrap document for `dmzd-webbs install`
	installerState  = "/var/lib/dmz/installer/expires"

	ProbeKeys  = "/etc/dmz/probe_authorized_keys"
	ProbeSshd  = "/etc/ssh/sshd_config.d/dmz-probe.conf"
	ProbeTimer = "dmz-probe-expire"
	ProbeCmd   = "/usr/bin/dmzctl host probe"
	probeShell = "/bin/sh"
	probeState = "/var/lib/dmz/probe-expires"

	DefaultFor = 24 * time.Hour
	MaxFor     = 7 * 24 * time.Hour
	MinFor     = time.Minute

	dmzctlPath     = "/usr/bin/dmzctl"
	passwdPath     = "/etc/passwd"
	groupPath      = "/etc/group"
	configPath     = "/etc/dmz/gateway.yml"
	nodeConfigPath = "/etc/dmz/node.yml"
	shellsPath     = "/etc/shells"
	cmdTimeout     = 20 * time.Second
	sudoersMode    = 0o440
)

var geteuid = os.Geteuid

// AccountExists reports whether name has a line in /etc/passwd below root (R-DOC-7).
func AccountExists(root, name string) bool {
	f, err := os.Open(rp(root, passwdPath))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if n, _, _ := strings.Cut(sc.Text(), ":"); n == name {
			return true
		}
	}
	return false
}

// GroupExists reports a group of that name in the box's /etc/group (below root in tests).
func GroupExists(root, name string) bool {
	f, err := os.Open(rp(root, groupPath))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if n, _, _ := strings.Cut(sc.Text(), ":"); n == name {
			return true
		}
	}
	return false
}

func rp(root, p string) string {
	if root != "" {
		return filepath.Join(root, strings.TrimLeft(p, "/"))
	}
	return p
}

// ParseFor reads a duration with the extra unit d (days) and enforces MinFor and MaxFor.
func ParseFor(s string) (time.Duration, error) {
	if s == "" {
		return DefaultFor, nil
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		v, err := strconv.Atoi(n)
		if err != nil {
			return 0, cli.Errorf("--for %q: not a duration (examples: 90m, 24h, 7d)", s)
		}
		d = time.Duration(v) * 24 * time.Hour
	} else {
		v, err := time.ParseDuration(s)
		if err != nil {
			return 0, cli.Errorf("--for %q: not a duration (examples: 90m, 24h, 7d)", s)
		}
		d = v
	}
	if d < MinFor || d > MaxFor {
		return 0, cli.Errorf("--for %s: the window is 1m to 7d", s)
	}
	return d, nil
}

func cmd(argv ...string) apply.Cmd { return apply.Cmd{Argv: argv} }

func needRoot(c *cli.Ctx, what string) bool {
	if c.Root() == "" && geteuid() != 0 {
		c.Failf("%s needs root: run: sudo dmzctl %s", what, what)
		return false
	}
	return true
}

// writeFile writes below root with the mode, creating the directory.
func writeFile(c *cli.Ctx, p string, data string, mode os.FileMode) error {
	real := c.RP(p)
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		return err
	}
	return os.WriteFile(real, []byte(data), mode)
}

func removeFile(c *cli.Ctx, p string) { _ = os.Remove(c.RP(p)) }

// addShell lists shell in /etc/shells once (R-SEC-44): Arch's console login runs pam_shells, which refuses an account whose shell is not listed
// ("User has an invalid shell", dmzd-0, 2026-11-23).
func addShell(c *cli.Ctx, shell string) error {
	p := c.RP(shellsPath)
	b, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == shell {
			return nil
		}
	}
	s := string(b)
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return atomicWrite(p, s+shell+"\n", 0o644)
}

// removeShell takes shell out of /etc/shells again; the other lines stay as they are.
func removeShell(c *cli.Ctx, shell string) {
	p := c.RP(shellsPath)
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var keep []string
	lines := strings.SplitAfter(string(b), "\n")
	for _, l := range lines {
		if strings.TrimSpace(l) != shell {
			keep = append(keep, l)
		}
	}
	if len(keep) != len(lines) {
		_ = atomicWrite(p, strings.Join(keep, ""), 0o644)
	}
}

func atomicWrite(p, data string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".dmz-new"
	if err := os.WriteFile(tmp, []byte(data), mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func reloadSshd(c *cli.Ctx) {
	c.ExecRaw(cmdTimeout, cmd("systemctl", "reload", "sshd.service")) // best effort: sshd may not run on a console-only box
}

// armTimer replaces the transient unit that runs `dmzctl <group> disable` at the end of the window.
func armTimer(c *cli.Ctx, unit, group string, d time.Duration) error {
	c.ExecRaw(cmdTimeout, cmd("systemctl", "stop", unit+".timer"))
	return c.ExecRaw(cmdTimeout, cmd("systemd-run", "--unit="+unit, "--on-active="+strconv.Itoa(int(d.Seconds()))+"s",
		"--timer-property=AccuracySec=1s", dmzctlPath, group, "disable")).Err
}

func dropTimer(c *cli.Ctx, unit string) {
	c.ExecRaw(cmdTimeout, cmd("systemctl", "stop", unit+".timer"))
	c.ExecRaw(cmdTimeout, cmd("systemctl", "reset-failed", unit+".service"))
}

// setExpiry records the end time (nothing secret) and sets the account expiry to the day after, so the timer ends the account first.
func setExpiry(c *cli.Ctx, user, state string, until time.Time) error {
	if err := writeFile(c, state, until.UTC().Format(time.RFC3339)+"\n", 0o644); err != nil {
		return err
	}
	day := until.UTC().AddDate(0, 0, 1).Format("2006-01-02")
	return c.ExecRaw(cmdTimeout, cmd("chage", "-E", day, user)).Err
}

func readExpiry(c *cli.Ctx, state string) (time.Time, bool) {
	b, err := os.ReadFile(c.RP(state))
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t, err == nil
}

func statusLine(c *cli.Ctx, user, state string) {
	if !AccountExists(c.Root(), user) {
		c.Printf("%s: not enabled\n", user)
		return
	}
	if t, ok := readExpiry(c, state); ok {
		left := t.Sub(c.Now()).Round(time.Minute)
		if left < 0 {
			c.Printf("%s: ENABLED, past its expiry (%s): run dmzctl %s disable\n", user, t.Format(time.RFC3339), user)
			return
		}
		c.Printf("%s: ENABLED until %s (%s left)\n", user, t.Format(time.RFC3339), left)
		return
	}
	c.Printf("%s: ENABLED, no expiry recorded: run dmzctl %s disable\n", user, user)
}

// RemovalDelay is the delay of ScheduleRemoval (R-SEC-44).
const RemovalDelay = 2 * time.Minute

// ScheduleRemoval arms the expiry timers of the installer and probe accounts that exist with a short delay, so `dmzctl installer disable` and
// `dmzctl probe disable` run after the takeover is confirmed (R-SEC-44). It never calls userdel itself: the account may be the login that runs
// `host confirm`. It prints one line when it armed something and nothing when neither account exists; a failure to arm only warns.
func ScheduleRemoval(c *cli.Ctx, delay time.Duration) {
	type acct struct{ user, unit, group string }
	armed := false
	for _, a := range []acct{{InstallerUser, InstallerTimer, "installer"}, {ProbeUser, ProbeTimer, "probe"}} {
		if !AccountExists(c.Root(), a.user) {
			continue
		}
		if err := armTimer(c, a.unit, a.group, delay); err != nil {
			c.Printf("warning: could not schedule the removal of the %s login (%v): run: sudo dmzctl %s disable\n", a.user, err, a.group)
			continue
		}
		armed = true
	}
	if armed {
		c.Printf("the installer and probe logins are removed in %d minutes (R-SEC-44)\n", int(delay.Minutes()))
	}
}

// userAdd runs useradd; the last argument is the user. A group of the user's name left without its user (an earlier account removed while the
// group stayed, rig 1b run 1358) makes a plain useradd refuse ("group installer exists"), so the account joins that group as its primary one (R-SEC-44).
func userAdd(c *cli.Ctx, args ...string) error {
	if n := len(args); n > 0 && GroupExists(c.Root(), args[n-1]) {
		args = append(append(append([]string{}, args[:n-1]...), "-g", args[n-1]), args[n-1])
	}
	r := c.ExecRaw(cmdTimeout, cmd(append([]string{"useradd"}, args...)...))
	if r.Err != nil {
		return cli.Errorf("useradd: %s", strings.TrimSpace(r.Stderr+" "+r.Err.Error()))
	}
	return nil
}
