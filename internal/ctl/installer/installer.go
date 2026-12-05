// SPDX-License-Identifier: GPL-2.0-only

package installer

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// AllowedCommands is the one list of what `installer` may run as root (R-SEC-44, Q-WEB-8): fixed commands with fixed arguments, never a shell. The
// sudoers file is generated from it and the test compares the file to the documented text. The one wildcard is the argument list of `emergency
// listen-on`, whose address and network are the point of the command (the command itself refuses wildcards and bad networks, R-CLI-58).
// `dmzctl backup` and `dmzctl restore` are deliberately not here.
var AllowedCommands = []string{
	"/usr/bin/dmzd-webbs install " + InstallerStaged,
	"/usr/bin/dmzctl host check",
	"/usr/bin/dmzctl host takeover",
	"/usr/bin/dmzctl host confirm",
	"/usr/bin/dmzctl host rollback",
	"/usr/bin/dmzctl bootstrap --yes",
	"/usr/bin/dmzctl bootstrap --status",
	"/usr/bin/dmzctl bootstrap rollback",
	"/usr/bin/dmzctl webbs on",
	"/usr/bin/dmzctl webbs off",
	"/usr/bin/dmzctl webbs status",
	"/usr/bin/dmzctl emergency listen-on *",
	"/usr/bin/dmzctl emergency off",
	"/usr/bin/dmzctl emergency status",
}

// Sudoers renders the drop-in from AllowedCommands.
func Sudoers() string {
	var b strings.Builder
	b.WriteString("# dmzd installer account (R-SEC-44): a fixed list of commands, no shell, no ALL. Removed by `dmzctl installer disable`.\n")
	for _, c := range AllowedCommands {
		b.WriteString(InstallerUser + " ALL=(root) NOPASSWD: " + c + "\n")
	}
	return b.String()
}

// SshdDropin renders the sshd drop-in that keeps the account on the console (R-SEC-44: refused over ssh).
func SshdDropin() string {
	return "# dmzd installer account (R-SEC-44, Q-WEB-8): local console only, never ssh. Removed by `dmzctl installer disable`.\nDenyUsers " + InstallerUser + "\n"
}

// ShellScript is /usr/lib/dmz/installer-shell, the login shell of the account (installed by the package).
const ShellScript = "#!/bin/sh\n# the login shell of the dmzd installer account (R-SEC-44): the dialog and nothing else\nexec /usr/bin/dmzctl installer shell\n"

// DialogHook is the one place the installer dialog plugs in: the package that implements it assigns it from its init. Until then `shell` says
// so. It runs on the console with the account's own rights and returns the exit status.
var DialogHook func(c *cli.Ctx, a *cli.Args) int

// Spec is the `installer` group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "installer", Root: cli.RootYes, Help: "the console-only installer account of a bare box (root; R-SEC-44)",
		Desc: "dmzctl installer: the temporary local login `installer` (default password " + DefaultPassword + ") that runs the installer dialog on the console.\n\n" +
			"  dmzctl installer enable [--for 24h]   create it (a box without a gateway.yml only), with its sudoers list, the ssh deny and an expiry (at most 7d)\n" +
			"  dmzctl installer disable              remove it (idempotent)\n" +
			"  dmzctl installer status               is it enabled, until when\n\n" +
			"The doctor reports an existing installer account as CRITICAL (R-DOC-7).\n",
		Subs: []*cli.Spec{
			{Name: "enable", Help: "create the account (bare box only)",
				Flags: []*cli.Flag{
					{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Metavar: "DURATION", Help: "how long it stays (default 24h, at most 7d)"},
					{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "also on a box that has a gateway.yml"}},
				Run: runEnable},
			{Name: "disable", Help: "remove the account, its home, sudoers entry, ssh drop-in and timer", Run: runDisable},
			{Name: "status", Help: "is the account enabled", Run: func(c *cli.Ctx, _ *cli.Args) int { statusLine(c, InstallerUser, installerState); return 0 }},
			{Name: "shell", Root: cli.RootNone, Help: "what the account's login shell runs: the installer dialog", Run: runShell},
		},
	}
}

func runShell(c *cli.Ctx, a *cli.Args) int {
	if DialogHook == nil {
		c.Println("the installer dialog is not available in this build")
		return 1
	}
	return DialogHook(c, a)
}

func runEnable(c *cli.Ctx, a *cli.Args) int {
	if !needRoot(c, "installer enable") {
		return 1
	}
	d, err := ParseFor(a.Str("for"))
	if err != nil {
		return c.Fail(err)
	}
	return Enable(c, d, a.Bool("force"))
}

// Enable creates the installer account for d (the body of `installer enable`; the caller has checked root). Without force a box that has a gateway.yml is
// refused (R-SEC-44); `dmzctl provision start` passes force because the minimal configuration exists by then (R-SEC-46).
func Enable(c *cli.Ctx, d time.Duration, force bool) int {
	// R-SEC-44: only a bare box. A gateway.yml means the box is configured.
	if _, err := os.Stat(c.RP(configPath)); err == nil && !force {
		return c.Failf("%s exists: this box is configured and the installer account is for a bare box (use --force to override)", configPath)
	}
	if _, err := os.Stat(c.RP(nodeConfigPath)); err == nil && !force { // R-CFG-58: the split layout has no gateway.yml
		return c.Failf("%s exists: this box is configured and the installer account is for a bare box (use --force to override)", nodeConfigPath)
	}
	if AccountExists(c.Root(), InstallerUser) {
		c.Println("the installer account exists already; refreshing its limits")
	} else if err := userAdd(c, "-m", "-s", InstallerShell, InstallerUser); err != nil {
		return c.Fail(err)
	}
	if err := addShell(c, InstallerShell); err != nil { // pam_shells refuses a login shell that /etc/shells does not list
		return c.Fail(cli.Errorf("cannot list %s in %s: %v", InstallerShell, shellsPath, err))
	}
	// the password goes to chpasswd on stdin: not in an argument, a file or a log line
	if r := c.ExecRaw(cmdTimeout, apply.Cmd{Argv: []string{"chpasswd"}, Stdin: InstallerUser + ":" + DefaultPassword + "\n"}); r.Err != nil {
		return c.Fail(cli.Errorf("chpasswd failed: %s", strings.TrimSpace(r.Stderr)))
	}
	until := c.Now().Add(d)
	if err := setExpiry(c, InstallerUser, installerState, until); err != nil {
		return c.Fail(err)
	}
	c.ExecRaw(cmdTimeout, cmd("install", "-d", "-m", "0700", "-o", InstallerUser, c.RP(filepath.Dir(InstallerStaged))))
	// the sudoers file is checked by visudo before it is moved into place
	tmp := SudoersFile + ".new"
	if err := writeFile(c, tmp, Sudoers(), sudoersMode); err != nil {
		return c.Fail(err)
	}
	if r := c.ExecRaw(cmdTimeout, cmd("visudo", "-cf", c.RP(tmp))); r.Err != nil {
		removeFile(c, tmp)
		return c.Fail(cli.Errorf("the sudoers file did not validate (visudo): %s", strings.TrimSpace(r.Stderr+r.Stdout)))
	}
	if err := os.Rename(c.RP(tmp), c.RP(SudoersFile)); err != nil {
		return c.Fail(err)
	}
	if err := writeFile(c, InstallerSshd, SshdDropin(), 0o644); err != nil {
		return c.Fail(err)
	}
	reloadSshd(c)
	if err := armTimer(c, InstallerTimer, "installer", d); err != nil {
		return c.Fail(cli.Errorf("the expiry timer did not start: %v (the account is enabled: run dmzctl installer disable when done)", err))
	}
	c.Printf("installer account enabled until %s: console login only, password %q (it is removed at the end)\n", until.UTC().Format("2006-01-02 15:04 MST"), DefaultPassword)
	return 0
}

// Rearm is R-SEC-44 after a reboot: the expiry timer is a transient unit and does not survive one. An installer account whose window is over is removed
// now; one still inside it gets its timer back for the time that is left. Nothing happens without the account.
func Rearm(c *cli.Ctx) {
	if !AccountExists(c.Root(), InstallerUser) {
		return
	}
	until, ok := readExpiry(c, installerState)
	if !ok || !c.Now().Before(until) {
		Disable(c)
		return
	}
	if c.ExecRaw(cmdTimeout, cmd("systemctl", "is-active", "--quiet", InstallerTimer+".timer")).Err == nil {
		return
	}
	if err := armTimer(c, InstallerTimer, "installer", until.Sub(c.Now())); err != nil {
		c.Printf("warning: the installer expiry timer did not start again (%v): dmzctl installer disable when done\n", err)
	}
}

func runDisable(c *cli.Ctx, _ *cli.Args) int {
	if !needRoot(c, "installer disable") {
		return 1
	}
	return Disable(c)
}

// Disable removes the installer account (the body of `installer disable`; the caller has checked root).
func Disable(c *cli.Ctx) int {
	dropTimer(c, InstallerTimer)
	if AccountExists(c.Root(), InstallerUser) {
		c.ExecRaw(cmdTimeout, cmd("pkill", "-KILL", "-u", InstallerUser))
		if r := c.ExecRaw(cmdTimeout, cmd("userdel", "-f", "-r", InstallerUser)); r.Err != nil && AccountExists(c.Root(), InstallerUser) {
			return c.Fail(cli.Errorf("userdel: %s", strings.TrimSpace(r.Stderr)))
		}
	}
	for _, p := range []string{SudoersFile, SudoersFile + ".new", InstallerSshd, installerState, InstallerStaged} {
		removeFile(c, p)
	}
	_ = os.Remove(c.RP(filepath.Dir(InstallerStaged)))
	removeShell(c, InstallerShell)
	reloadSshd(c)
	c.Println("installer account removed")
	return 0
}
