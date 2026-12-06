// SPDX-License-Identifier: GPL-2.0-only

// Package webbsctl is `dmzctl webbs on|off|status` (R-WEB-59): webbs mode on the box. `on` starts dmzd-webbs as a transient systemd unit under
// a non-root user with a run-time limit; the program writes /run/dmz/webbs-mode (the codes the console login message shows, R-CLI-60) and
// tells all consoles with wall when pairing mode starts and ends; `off` stops the unit and removes the file.
package webbsctl

import (
	"encoding/json"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

func init() { cli.Register(Spec()) }

// ModeFile is the announce file; helpcmd.WebbsModeFile names the same path (a test checks it).
const ModeFile = "/run/dmz/webbs-mode"

// Unit is the transient systemd unit of webbs mode.
const Unit = "dmz-webbs"

// DefaultListen and DefaultFor are the defaults of `webbs on`. Loopback is the safe first choice (R-WEB-14); a network address is given with
// --listen ADDR:PORT.
const (
	// R-WEB-1: loopback by default
	DefaultListen = "127.0.0.1:8444"
	DefaultFor    = 4 * time.Hour
)

// stateDir is the folder of the unit's user for the certificate and the draft (systemd creates it with StateDirectory=).
const stateDir = "/var/lib/dmz-webbs"

var (
	userExists = func(name string) bool { _, err := user.Lookup(name); return err == nil }
	geteuid    = os.Geteuid
)

// Spec is the `webbs` group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "webbs", Root: cli.RootYes, Help: "webbs mode: the browser bootstrap on this box (on, off, status)",
		Desc: "webbs mode runs dmzd-webbs as a transient unit (" + Unit + ") for a limited time under a non-root user. While it runs, the console login message shows the webbs code and, while pairing is on, the pairing code (dmzctl motd), and every console gets a message when pairing mode starts and ends. The file /run/dmz/webbs-mode holds the two one-time codes and is readable by all on purpose (R-WEB-59).",
		Subs: []*cli.Spec{
			{
				Name: "on", Help: "start webbs mode",
				Desc: "dmzctl webbs on [--listen ADDR:PORT] [--for DURATION]: starts dmzd-webbs as the transient unit " + Unit + " for DURATION (default 4h), as the installer account when it exists, else the sudo user, else nobody.",
				Flags: []*cli.Flag{
					{Names: []string{"--listen"}, Dest: "listen", Kind: cli.String, Default: DefaultListen, Metavar: "ADDR:PORT", Help: "address to listen on (default " + DefaultListen + "; a network address is allowed and named)"},
					{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Default: "4h", Metavar: "DURATION", Help: "how long webbs mode lasts (default 4h)"},
				},
				Run: runOn,
			},
			{Name: "off", Help: "stop webbs mode", Run: runOff},
			{Name: "status", Help: "is webbs mode on, and is pairing on", Run: runStatus},
		},
	}
}

func modeFile(c *cli.Ctx) string { return c.RP(ModeFile) }

// runUser is the account the unit runs as: never root.
func runUser(c *cli.Ctx) string {
	if userExists("installer") {
		return "installer"
	}
	if u := c.Env("SUDO_USER"); u != "" && u != "root" {
		return u
	}
	return "nobody"
}

func runOn(c *cli.Ctx, a *cli.Args) int {
	if c.Root() == "" && geteuid() != 0 {
		return c.Failf("webbs on needs root: run: sudo dmzctl webbs on")
	}
	dur, err := time.ParseDuration(a.Str("for"))
	if err != nil || dur < time.Minute {
		return c.Failf("--for %q is not a duration of at least a minute (4h, 90m)", a.Str("for"))
	}
	return On(c, a.Str("listen"), dur)
}

// On starts webbs mode on listen (ADDR:PORT) for dur; the caller has checked root. It is the body of `webbs on`, exported for `dmzctl provision start`
// (R-CLI-73, R-WEB-65).
func On(c *cli.Ctx, listen string, dur time.Duration) int { return OnWith(c, listen, dur, Opts{}) }

// Opts are what provisioning adds to the webbs unit (R-SEC-48, R-WEB-73).
type Opts struct {
	// Credential is a root-only file handed to the unit as its systemd credential apply-token (LoadCredential=): never an argument or the environment.
	Credential string
	// APIURL is the daemon's provisioning listener, given to webbs as --apply-api.
	APIURL string
}

// CredentialName is the systemd credential that holds the provisioning apply token (R-SEC-48); webbs reads $CREDENTIALS_DIRECTORY/apply-token.
const CredentialName = "apply-token"

// OnWith is On with the provisioning additions.
func OnWith(c *cli.Ctx, listen string, dur time.Duration, o Opts) int {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return c.Failf("--listen %q is not ADDR:PORT", listen)
	}
	if net.ParseIP(host) == nil {
		return c.Failf("--listen %q: a host name is refused; give an IP address", listen)
	}
	if r := c.ExecRaw(0, apply.Cmd{Argv: []string{"systemctl", "is-active", "--quiet", Unit}}); r.Err == nil {
		return c.Failf("webbs mode is already on (unit %s): dmzctl webbs off first", Unit)
	}
	who := runUser(c)
	file := modeFile(c)
	until := c.Now().Add(dur)
	if r := c.ExecRaw(0, apply.Cmd{Argv: []string{"install", "-d", "-m", "0755", dirOf(file)}}); r.Err != nil {
		return c.Fail(r.Err)
	}
	argv := []string{"systemd-run", "--unit=" + Unit, "--collect",
		"--property=RuntimeMaxSec=" + strconv.Itoa(int(dur.Seconds())),
		"--property=User=" + who,
		"--property=StateDirectory=dmz-webbs",
		"--property=WorkingDirectory=" + stateDir,
		"--setenv=HOME=" + stateDir,
		"--setenv=XDG_CONFIG_HOME=" + stateDir,
		// the file is made for the unit's user before it starts and removed whatever way the unit ends (both run as root)
		"--property=ExecStartPre=+install -m 0644 -o " + who + " /dev/null " + file,
		"--property=ExecStopPost=+rm -f " + file}
	if o.Credential != "" {
		argv = append(argv, "--property=LoadCredential="+CredentialName+":"+o.Credential)
	}
	argv = append(argv, "/usr/bin/dmzd-webbs", "--listen", listen, "--out", stateDir)
	if o.APIURL != "" {
		if knowsFlag(c, "apply-api") {
			argv = append(argv, "--apply-api", o.APIURL)
		} else { // R-SEC-48, R-WEB-27: a dmzd-webbs older than this dmzctl does not know the flag and would refuse to start (rig run 1328)
			c.Printf("note: the installed dmzd-webbs cannot apply from the page (it is older than dmzctl); update it to apply from the review, or save the file and apply it at the console.\n")
		}
	}
	if !net.ParseIP(host).IsLoopback() {
		argv = append(argv, "--network")
	}
	argv = append(argv, "--announce", file, "--announce-until", until.Format(time.RFC3339))
	if r := c.ExecRaw(0, apply.Cmd{Argv: argv}); r.Err != nil {
		return c.Fail(r.Err)
	}
	c.Printf("webbs mode is on until %s (unit %s, user %s, listening on %s).\n", until.UTC().Format("2006-01-02 15:04 MST"), Unit, who, listen)
	c.Println("The webbs code and the pairing code are in the console login message: dmzctl motd")
	if !net.ParseIP(host).IsLoopback() {
		c.Printf("Warning: a network address: anyone who can reach %s can try the one-time code.\n", listen)
	}
	return 0
}

// knowsFlag: the installed dmzd-webbs lists the flag in its usage (`-h`).
func knowsFlag(c *cli.Ctx, name string) bool {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"/usr/bin/dmzd-webbs", "-h"}})
	return strings.Contains(r.Stdout+r.Stderr, "-"+name+" ")
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "."
}

func runOff(c *cli.Ctx, a *cli.Args) int {
	if c.Root() == "" && geteuid() != 0 {
		return c.Failf("webbs off needs root: run: sudo dmzctl webbs off")
	}
	return Off(c)
}

// Off stops webbs mode (the body of `webbs off`, exported for `dmzctl provision off`).
func Off(c *cli.Ctx) int {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"systemctl", "stop", Unit}})
	_ = os.Remove(modeFile(c))
	if r.Err != nil && !strings.Contains(r.Stderr, "not loaded") {
		c.Printf("the unit %s did not stop cleanly (%v); the mode file is removed\n", Unit, r.Err)
		return 1
	}
	c.Println("webbs mode is off")
	return 0
}

// ReadAnnouncement returns the codes webbs mode announces (R-WEB-59), or nil when the mode file is missing or unreadable.
func ReadAnnouncement(c *cli.Ctx) *webbs.Announcement {
	raw, err := os.ReadFile(modeFile(c))
	if err != nil {
		return nil
	}
	var an webbs.Announcement
	if json.Unmarshal(raw, &an) != nil {
		return nil
	}
	return &an
}

// Active reports whether the webbs unit runs.
func Active(c *cli.Ctx) bool {
	return c.ExecRaw(0, apply.Cmd{Argv: []string{"systemctl", "is-active", "--quiet", Unit}}).Err == nil
}

func runStatus(c *cli.Ctx, a *cli.Args) int {
	active := c.ExecRaw(0, apply.Cmd{Argv: []string{"systemctl", "is-active", "--quiet", Unit}}).Err == nil
	if !active {
		c.Println("webbs mode: off")
		return 0
	}
	c.Println("webbs mode: on (unit " + Unit + ")")
	raw, err := os.ReadFile(modeFile(c))
	if err != nil {
		c.Println("  the mode file is not written yet")
		return 0
	}
	var an webbs.Announcement
	if json.Unmarshal(raw, &an) != nil {
		c.Println("  the mode file is unreadable")
		return 0
	}
	if an.WebbsCode != "" {
		c.Println("  webbs code:    " + an.WebbsCode)
	} else {
		c.Println("  webbs code:    used")
	}
	if an.Pairing {
		c.Println("  pairing mode:  on")
		c.Println("  pairing code:  " + an.PairingCode)
	} else {
		c.Println("  pairing mode:  off")
	}
	return 0
}
