// SPDX-License-Identifier: GPL-2.0-only

// Package hapeer is `dmzctl ha peer setup` and `dmzctl ha peer status` (R-OVL-5; R-CLI-84 to R-CLI-86): the admin overlay and admin.peer of both nodes
// of a pair, set up from the HA pairing, run on the primary over the admin's ssh session to the secondary. `ha add` runs the same core (Link) at its
// end (R-CLI-80).
package hapeer

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/hassh"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
)

func init() { ha.AddSub(Spec()) }

// Paths on the primary.
const (
	StateDir  = "/var/lib/dmz/ha-peer"
	StateFile = StateDir + "/state.json"
	LogDir    = "/var/log/dmz"
)

// Spec is `ha peer`.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "peer", Help: "the pair's API link: the admin overlay and admin.peer, set up from the pairing",
		Subs: []*cli.Spec{
			{
				Name: "setup", Help: "set up (or check, or with --undo remove) the admin overlay and admin.peer on both nodes",
				Desc: "dmzctl ha peer setup [LOGIN@HOST]: run as root (sudo) on the primary. HOST is the secondary, by default its address on the HA cable " +
					"(ha.peer); LOGIN defaults to the admin who ran sudo. Both nodes get the admin overlay and admin.peer (overlay key, API certificate pin, a peer " +
					"token made on the other node), the standby first, each under its daemon's rollback window, confirmed only after the overlay works. A second " +
					"run changes nothing. docs/admin/FIELD-OPERATIONS.md section 11",
				Args: []*cli.Arg{{Name: "target", N: cli.Optional}},
				Flags: []*cli.Flag{
					{Names: []string{"--paths"}, Dest: "paths", Kind: cli.String, Default: "lan", Help: "the overlay's paths: lan, or lan,ha (ha needs an IPv4 ha.peer)"},
					{Names: []string{"--window"}, Dest: "window", Kind: cli.Int, Default: "10", Help: "minutes before an unconfirmed change on a node rolls back (5 to 60)"},
					{Names: []string{"--undo"}, Dest: "undo", Kind: cli.Bool, Help: "remove the admin overlay, admin.peer and the peer tokens from both nodes"},
					{Names: []string{"--no-journal"}, Dest: "no-journal", Kind: cli.Bool, Help: "leave dmzctl's command journal as it is on both nodes (default: switched on, Q-HA-36)"},
					{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Hidden: true, Help: "answer yes (tests only: the host key is then not confirmed)"},
					{Names: []string{"--respond"}, Dest: "respond", Kind: cli.Bool, Hidden: true},
				},
				Run: runSetup,
			},
			{
				Name: "recover", Help: "diagnose a pair that failed halfway and print the console steps to bring it back (read only; R-HA-54, R-HA-55)",
				Desc: "dmzctl ha peer recover [--via [LOGIN@]HOST]: run as root (sudo). Reads this node's HA secret, sync key, tunnel keys, HA link, peer pin, " +
					"takeover and bootstrap state, and with --via the peer's by hash. Prints each item (ok, MISSING, DIFFERS, unknown), the evidence, and a numbered plan " +
					"for you to run on the consoles. It changes nothing, never prints a secret and never chooses which node to trust. Exit 0 when nothing is wrong, 1 when " +
					"something is. docs/install/HA-SETUP.md, Recovering a pair",
				Flags: []*cli.Flag{
					{Names: []string{"--via"}, Dest: "via", Kind: cli.String, Metavar: "[LOGIN@]HOST", Help: "also read the peer over ssh (host key confirmed and pinned) and compare by hash"},
					{Names: []string{"--report"}, Dest: "report", Kind: cli.Bool, Hidden: true},
					{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Hidden: true, Help: "answer yes (tests only: the host key is then not confirmed)"},
				},
				Run: runRecover,
			},
			{
				Name: "status", Help: "this node's admin overlay, its devices and handshakes, and the sync status through its daemon (read only)",
				Run: runStatus,
			},
		},
	}
}

// Hooks the tests replace.
var (
	isRoot     = func() bool { return os.Geteuid() == 0 }
	newSession = func(c *cli.Ctx, login, host string, ask func(string) bool) (hassh.Remote, error) {
		s, err := hassh.Open(c, login, host, hassh.Options{What: "the other node", DirPrefix: "dmz-ha-peer-", Ask: ask})
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	ttyIn = func() (*os.File, error) { return os.Open("/dev/tty") }
)

func runSetup(c *cli.Ctx, a *cli.Args) int {
	if a.Bool("respond") {
		return respond(c)
	}
	if !isRoot() {
		return c.Failf("ha peer setup changes both nodes: run it with sudo (sudo dmzctl ha peer setup)")
	}
	b, err := config.ReadFile(c.ConfigPath(a))
	if err != nil {
		return c.Fail(err)
	}
	m, err := resolve(b)
	if err != nil {
		return c.Failf("the document is invalid: %v", err)
	}
	if m.Ha == nil {
		return c.Failf("this node is not part of a pair (no ha section)")
	}
	if !m.Ha.IsPrimary() {
		return c.Failf("this node is the secondary: run it on the primary (edits are made on the primary, Q-HA-38)")
	}
	login, host, err := parseTarget(a.Str("target"), c.Env("SUDO_USER"), m.Ha.Peer.String())
	if err != nil {
		return c.Fail(err)
	}
	w := a.Int("window")
	if w < 5 || w > 60 {
		return c.Failf("--window is 5 to 60 minutes")
	}
	var ps []string
	for _, p := range strings.Split(a.Str("paths"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			ps = append(ps, p)
		}
	}
	in := bufio.NewReader(c.Stdin)
	ask := func(q string) bool {
		if a.Bool("yes") {
			return true
		}
		fmt.Fprint(c.Stderr, q+" [y/N] ")
		line, _ := in.ReadString('\n')
		l := strings.ToLower(strings.TrimSpace(line))
		return l == "y" || l == "yes"
	}
	say := func(f string, v ...any) { c.Printf(f+"\n", v...) }
	// R-CLI-85: the terminal may go away; SIGHUP is ignored and everything is also written to a log
	signal.Ignore(syscall.SIGHUP)
	if err := os.MkdirAll(c.RP(LogDir), 0o755); err == nil {
		lp := c.RP(LogDir + "/ha-peer-" + c.Now().Format("20060102-150405") + ".log")
		if f, err := os.OpenFile(lp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			defer f.Close()
			c.Stdout, c.Stderr = io.MultiWriter(f, c.Stdout), io.MultiWriter(f, c.Stderr)
			say("log: %s", lp)
		}
	}
	r, err := newSession(c, login, host, ask)
	if err != nil {
		return c.Fail(err)
	}
	defer r.Close()
	if s, ok := r.(*hassh.Session); ok {
		if err := sudo(c, s, host); err != nil {
			return c.Fail(err)
		}
	}
	o := Opts{Paths: ps, Window: w, Ask: ask, Say: say, Journal: !a.Bool("no-journal"), Now: c.Now}
	p, s := &Local{C: c}, NewRemote(r, say)
	if a.Bool("undo") {
		if err := Undo(c.Ctx, p, s, o); err != nil {
			record(c, "undo failed")
			return c.Failf("%v", err)
		}
		record(c, "removed")
		say("\nDone: the admin overlay and admin.peer are removed from both nodes.")
		return 0
	}
	res, err := Link(c.Ctx, p, s, o)
	if err != nil {
		record(c, "failed")
		return c.Failf("%v", err)
	}
	record(c, "linked")
	say("\nDone: both nodes reach each other's API over the admin overlay (applied on: %s; tokens made: %d; older tokens revoked: %d).",
		orNone(res.Applied), res.Tokens, res.Revoked)
	if len(res.Drift) > 0 {
		say("The nodes differ (above): the drift alarm (AL-HA-14, AL-HA-15) fires until you push from the primary. Decide which node is right first.")
	}
	return 0
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// record writes the last run's stage and time (R-CLI-85).
func record(c *cli.Ctx, stage string) {
	if os.MkdirAll(c.RP(StateDir), 0o700) != nil {
		return
	}
	raw, _ := json.Marshal(map[string]string{"stage": stage, "at": c.Now().Format(time.RFC3339)})
	_ = os.WriteFile(c.RP(StateFile), append(raw, '\n'), 0o600)
}

// parseTarget splits LOGIN@HOST; the host defaults to the secondary's HA address, the login to the admin who ran sudo.
func parseTarget(t, sudoUser, haPeer string) (string, string, error) {
	login, host, ok := strings.Cut(t, "@")
	if !ok {
		login, host = sudoUser, t
	}
	if host == "" {
		host = haPeer
	}
	if login == "" {
		login = "root"
	}
	if !regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`).MatchString(login) {
		return "", "", fmt.Errorf("login %q is not a user name", login)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`).MatchString(host) {
		return "", "", fmt.Errorf("host %q: give a host name or an address", host)
	}
	return login, host, nil
}

// sudo finds how the login becomes root on the secondary (root, sudo without a password, or the password asked once) and checks it.
func sudo(c *cli.Ctx, s *hassh.Session, host string) error {
	if o, _, err := s.Run(c.Ctx, "id -u", nil, false); err == nil && strings.TrimSpace(o) == "0" {
		s.SetSudo("root", nil)
	} else if _, _, err := s.Run(c.Ctx, "sudo -n true", nil, false); err == nil {
		s.SetSudo("nopasswd", nil)
	} else {
		tty, err := ttyIn()
		if err != nil {
			return fmt.Errorf("sudo on the secondary needs its password and there is no terminal to ask on: %v", err)
		}
		defer tty.Close()
		fmt.Fprintf(c.Stderr, "sudo password of %s on %s (asked once, kept in memory only): ", s.Login(), host)
		pw, err := secret.ReadHidden(tty)
		fmt.Fprintln(c.Stderr)
		if err != nil {
			return err
		}
		s.SetSudo("password", []byte(pw))
	}
	if _, e, err := s.Run(c.Ctx, "true", nil, true); err != nil {
		return fmt.Errorf("%w (%v %s)", hassh.ErrNoSudo, err, strings.TrimSpace(e))
	}
	return nil
}

// runStatus is `ha peer status` (R-CLI-86): this node only, read only; the peer is seen through the daemon's sync status over the overlay.
func runStatus(c *cli.Ctx, _ *cli.Args) int {
	l := &Local{C: c}
	f, err := l.Facts(c.Ctx)
	if err != nil {
		return c.Fail(err)
	}
	if f.DocErr != "" {
		return c.Failf("the document is invalid: %s", f.DocErr)
	}
	c.Printf("node        %s (%s, %s)\n", f.Hostname, orDash(f.Role), orDash(f.State))
	if strings.TrimSpace(f.Admin) == "" {
		c.Println("admin       none: dmzctl ha peer setup on the primary sets it up")
	} else {
		c.Println("admin:")
		for _, ln := range strings.Split(strings.TrimRight(f.Admin, "\n"), "\n") {
			c.Println("  " + ln)
		}
	}
	if len(f.Links) == 0 {
		c.Println("devices     no wgadm device")
	}
	for _, name := range sortedKeys(f.Links) {
		hs := "no handshake yet"
		if t := f.Handshake[name]; t > 0 {
			hs = "last handshake " + c.Now().Sub(time.Unix(t, 0)).Round(time.Second).String() + " ago"
		}
		c.Printf("device      %s %s, %s\n", name, strings.Join(f.Links[name], " "), hs)
	}
	tok := "none"
	if f.TokenHash != "" {
		tok = TokenFile + " (sha256 " + f.TokenHash[:12] + "...)"
	}
	c.Printf("peer token  %s\n", tok)
	var st map[string]any
	if err := l.daemon(c.Ctx, "GET", "/v1/sync/status", nil, &st); err != nil {
		c.Printf("sync        %v\n", err)
	} else {
		c.Printf("sync        in_sync=%v\n", st["in_sync"])
	}
	if f.KeysSync != "" {
		c.Printf("key sync    %s\n", f.KeysSync)
	}
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
