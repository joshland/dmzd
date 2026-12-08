// SPDX-License-Identifier: GPL-2.0-only

// Package haadd is `dmzctl ha add LOGIN@HOST` (Q-HA-32; R-CLI-76 to R-CLI-80; docs/contracts/ha-add.md): a standalone box becomes the primary of a
// shared-WAN pair and a fresh Arch box becomes its secondary, from one command on the primary over the admin's own ssh. NICs are matched by the wire,
// the network is checked, both documents are written by `ha convert`'s code, and both nodes come up behind their own way back: the primary's dead-man
// timer and the secondary's takeover window.
package haadd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/addrwatch"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/bootstrap"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/hapeer"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/hassh"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
)

func init() { ha.AddSub(Spec()) }

// Remote is the session with the second box (R-CLI-76, docs/contracts/ha-add.md section 2); tests replace it with a fake.
type Remote = hassh.Remote

// Paths on the primary.
const (
	StateDir       = "/var/lib/dmz/ha-add"
	StandaloneFile = StateDir + "/standalone.yml" // the standalone document, put back by --revert
	StateFile      = StateDir + "/state.json"
	DeadMan        = "dmz-ha-add-revert" // the transient timer unit that runs --revert
	LogDir         = "/var/log/dmz"
)

// Spec is `ha add`.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "add", Help: "make this standalone box the primary of a shared-WAN pair, with a fresh Arch box as the secondary, over ssh",
		Desc: "dmzctl ha add LOGIN@HOST: run as root on the standalone box (sudo). HOST is the second box: Arch Linux installed, reachable over ssh by " +
			"LOGIN with a key, the ssh agent (sudo --preserve-env=SSH_AUTH_SOCK) or a password, with sudo. Nothing is changed before you answer the " +
			"last question; every command run on the second box is printed. Run it from the console or in tmux: the LAN address moves during the change " +
			"(if your session drops anyway, both boxes come back by themselves). docs/install/HA-ADD.md",
		Args: []*cli.Arg{{Name: "target", N: cli.Optional}},
		Flags: []*cli.Flag{
			{Names: []string{"--ha-nic"}, Dest: "ha-nic", Kind: cli.String, Metavar: "MAC", Help: "this node's NIC for the HA cable (default: the only NIC the config does not use)"},
			{Names: []string{"--wan-dhcp"}, Dest: "wan-dhcp", Kind: cli.Bool, Help: "the WAN is static now: switch it to DHCP (the shared WAN needs a lease; only when the ISP hands one out)"},
			{Names: []string{"--witness"}, Dest: "witness", Kind: cli.String, Metavar: "IP", Help: "a LAN host both nodes can ping, the tie-breaker of a split"},
			{Names: []string{"--takeback-delay"}, Dest: "takeback-delay", Kind: cli.Int, Help: "seconds before the primary takes the WAN back after it returns"},
			{Names: []string{"--secondary-hostname"}, Dest: "secondary-hostname", Kind: cli.String, Help: "default: this node's name with -b"},
			{Names: []string{"--window"}, Dest: "window", Kind: cli.Int, Default: "20", Help: "minutes before an unfinished change undoes itself"},
			{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "the second box has node.yml, dmzd.yml or a gateway.yml: back them up to /var/lib/dmz/backup there and replace them (pair secrets and pins are never replaced)"},
			{Names: []string{"--no-journal"}, Dest: "no-journal", Kind: cli.Bool, Help: "leave dmzctl's command journal as it is on both boxes (default: switched on on both, Q-HA-36)"},
			{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Hidden: true, Help: "answer yes (tests only: the host key is then not confirmed)"},
			{Names: []string{"--listen"}, Dest: "listen", Kind: cli.Int, Hidden: true},
			{Names: []string{"--nonce"}, Dest: "nonce", Kind: cli.String, Hidden: true},
			{Names: []string{"--receive"}, Dest: "receive", Kind: cli.Bool, Hidden: true},
			{Names: []string{"--revert"}, Dest: "revert", Kind: cli.Bool, Hidden: true},
		},
		Run: run,
	}
}

func run(c *cli.Ctx, a *cli.Args) int {
	switch {
	case a.Int("listen") > 0:
		return runListen(c, a)
	case a.Bool("receive"):
		return runReceive(c, a)
	case a.Bool("revert"):
		return runRevert(c, a)
	}
	return runAdd(c, a)
}

// Hooks the tests replace.
var (
	isRoot     = func() bool { return os.Geteuid() == 0 }
	newSession = openSSH
	probeSend  = sendProbes
	probeWait  = 1500 * time.Millisecond
	pollEvery  = 5 * time.Second
	settleWait = 90 * time.Second
	localArch  = func() string { return archName(runtime.GOARCH) }
	ttyIn      = func() (*os.File, error) { return os.Open("/dev/tty") }
	applyDoc   = cli.ApplyDocument
	// linkPeer is the last step (R-OVL-5): the core of `ha peer setup` over this run's session; the last question covered it, the journal is already set
	linkPeer = func(x *adder) error {
		_, err := hapeer.Link(x.c.Ctx, &hapeer.Local{C: x.c}, hapeer.NewRemote(x.r, x.say),
			hapeer.Opts{Window: min(x.window, 60), Say: x.say, Now: x.c.Now, Wait: 3 * time.Minute})
		return err
	}
)

func archName(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return goarch
}

// adder carries one run of `ha add`.
type adder struct {
	c       *cli.Ctx
	a       *cli.Args
	path    string
	cfg     *config.Map
	m       *model.Model
	r       Remote
	host    string
	facts   Facts
	local   map[string]NIC // role -> this node's NIC
	match   Match
	conv    *ha.Converted
	pm, sm  *model.Model // the converted documents' models
	ptext   string
	stext   string
	haLocal netip.Prefix // this node's HA address (temporary until the apply)
	haPeer  netip.Addr
	window  int // minutes
	in      *bufio.Reader

	noJournal bool // --no-journal: leave both boxes' command journals as they are (Q-HA-36)
	takeover  bool // the second box's takeover was started: a failure stops it first (Q-HA-37)
}

func (x *adder) say(f string, v ...any) { x.c.Printf(f+"\n", v...) }

func (x *adder) ask(q string) bool {
	if x.a.Bool("yes") {
		return true
	}
	fmt.Fprint(x.c.Stderr, q+" [y/N] ")
	line, _ := x.in.ReadString('\n')
	l := strings.ToLower(strings.TrimSpace(line))
	return l == "y" || l == "yes"
}

func printLines(c *cli.Ctx, ls []Line) {
	for _, l := range ls {
		c.Printf("  %-4s %s\n", l.Level, l.Text)
	}
}

// remote runs one command on the second box and prints it first (R-CLI-76: every command is shown).
func (x *adder) remote(timeout time.Duration, cmdline string, stdin []byte, sudo bool) (string, error) {
	shown := cmdline
	if len(shown) > 120 || strings.Contains(shown, "\n") {
		shown = strings.SplitN(shown, "\n", 2)[0]
		if len(shown) > 100 {
			shown = shown[:100]
		}
		shown += " ..."
	}
	prefix := "$"
	if sudo {
		prefix = "#"
	}
	x.say("  [%s] %s %s", x.r.Dest(), prefix, shown)
	ctx, cancel := context.WithTimeout(x.c.Ctx, timeout)
	defer cancel()
	o, e, err := x.r.Run(ctx, cmdline, stdin, sudo)
	if err != nil {
		tail := strings.TrimSpace(e)
		if tail == "" {
			tail = strings.TrimSpace(o)
		}
		if ls := strings.Split(tail, "\n"); len(ls) > 8 {
			tail = strings.Join(ls[len(ls)-8:], "\n")
		}
		return o, fmt.Errorf("%v: %s", err, tail)
	}
	return o, nil
}

func (x *adder) sh(timeout time.Duration, argv ...string) (string, error) {
	r := x.c.ExecRaw(timeout, apply.Cmd{Argv: argv})
	if r.Err != nil {
		return r.Stdout, fmt.Errorf("%s: %v %s", strings.Join(argv, " "), r.Err, strings.TrimSpace(r.Stderr))
	}
	return r.Stdout, nil
}

func runAdd(c *cli.Ctx, a *cli.Args) int {
	x := &adder{c: c, a: a, in: bufio.NewReader(c.Stdin)}
	if !isRoot() {
		return c.Failf("ha add changes this box: run it with sudo (sudo dmzctl ha add %s)", a.Str("target"))
	}
	login, host, err := parseTarget(a.Str("target"), c.Env("SUDO_USER"))
	if err != nil {
		return c.Fail(err)
	}
	x.host = host
	if a.Bool("force") { // R-HA-53: --force replaces what the second box has, secrets and pins included
		if err := sealflag.Refuse(c.RP(paths.HASealFile), "ha add --force"); err != nil {
			return c.Fail(err)
		}
	}
	x.noJournal = a.Bool("no-journal")
	if x.window = a.Int("window"); x.window < 5 || x.window > 120 {
		return c.Failf("--window is 5 to 120 minutes")
	}
	if err := x.prepare(); err != nil {
		return c.Fail(err)
	}
	r, err := newSession(x, login, host)
	if err != nil {
		return c.Fail(err)
	}
	x.r = r
	defer r.Close()
	cleanup, err := x.interactive()
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return c.Failf("%v\nnothing was changed on this box", err)
	}
	return x.bringUp()
}

// parseTarget splits LOGIN@HOST; the login defaults to the admin who ran sudo.
func parseTarget(t, sudoUser string) (string, string, error) {
	if t == "" {
		return "", "", fmt.Errorf("name the second box: dmzctl ha add LOGIN@HOST")
	}
	login, host, ok := strings.Cut(t, "@")
	if !ok {
		login, host = sudoUser, t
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

// prepare is everything on this node before the second box is touched: the config is a standalone one, the conversion is possible, the NICs are known.
func (x *adder) prepare() error {
	c := x.c
	x.path = c.ConfigPath(x.a)
	cfg, err := cli.LoadConfig(x.path)
	if err != nil {
		return err
	}
	m, err := ctlnet.LoadModel(c, x.a)
	if err != nil {
		return err
	}
	if m.Ha != nil {
		return fmt.Errorf("this box is already part of a pair (ha: in %s)", x.path)
	}
	x.cfg, x.m = cfg, m
	nics, err := localNICs(c)
	if err != nil {
		return err
	}
	x.local = map[string]NIC{}
	find := func(name string) (NIC, bool) {
		for _, n := range nics {
			if n.Name == name {
				return n, true
			}
		}
		return NIC{}, false
	}
	if n, ok := find(m.Wan.Name); ok {
		x.local[RoleWAN] = n
	} else {
		return fmt.Errorf("the WAN interface %s is not on this box", m.Wan.Name)
	}
	if len(m.Lans) == 0 {
		return fmt.Errorf("the config has no LAN")
	}
	if n, ok := find(m.Lans[0].Name); ok {
		x.local[RoleLAN] = n
	} else {
		return fmt.Errorf("the LAN interface %s is not on this box", m.Lans[0].Name)
	}
	hn, err := pickHANIC(c, m, nics, x.a.Str("ha-nic"))
	if err != nil {
		return err
	}
	x.local[RoleHA] = hn
	// the conversion with placeholders: every refusal (a static WAN without --wan-dhcp, flowtable, ...) before the second box is touched
	if _, err := ha.Convert(cfg, x.opts(Match{}, Facts{})); err != nil {
		return err
	}
	return nil
}

func (x *adder) opts(m Match, f Facts) ha.ConvertOpts {
	mac := func(role string) string {
		if n, ok := f.NIC(m[role]); ok {
			return n.MAC
		}
		return ""
	}
	return ha.ConvertOpts{Shape: "shared", HANIC: x.local[RoleHA].MAC, SecHostname: x.a.Str("secondary-hostname"), SecWANMAC: mac(RoleWAN),
		SecLANMAC: mac(RoleLAN), SecHAMAC: mac(RoleHA), Preempt: true, WANDHCP: x.a.Bool("wan-dhcp"), Witness: x.a.Str("witness"),
		TakebackDelay: x.a.Int("takeback-delay")}
}

// localNICs is `ip -j link` on this node.
func localNICs(c *cli.Ctx) ([]NIC, error) {
	r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "-j", "link", "show"}})
	if r.Err != nil {
		return nil, fmt.Errorf("ip -j link: %v", r.Err)
	}
	var nics []NIC
	if err := json.Unmarshal([]byte(r.Stdout), &nics); err != nil {
		return nil, fmt.Errorf("ip -j link: %v", err)
	}
	return nics, nil
}

// pickHANIC is the NIC for the HA cable: the one --ha-nic names, else the only physical NIC the config does not use.
func pickHANIC(c *cli.Ctx, m *model.Model, nics []NIC, want string) (NIC, error) {
	if want != "" {
		w := strings.ToLower(want)
		for _, n := range nics {
			if strings.ToLower(n.MAC) == w {
				return n, nil
			}
		}
		return NIC{}, fmt.Errorf("--ha-nic %s: no NIC of this box has that MAC", want)
	}
	usedName, usedMAC := map[string]bool{m.Wan.Name: true}, map[string]bool{strings.ToLower(m.Wan.Mac): true}
	for _, l := range m.Lans {
		usedName[l.Name], usedMAC[strings.ToLower(l.Mac)] = true, true
	}
	for _, l := range m.Links {
		usedName[l.Name], usedMAC[strings.ToLower(l.Mac)] = true, true
		if l.Parent != nil {
			usedName[*l.Parent] = true
		}
		for _, mb := range l.Members {
			usedMAC[strings.ToLower(mb.Mac)] = true
			if mb.Link != nil {
				usedName[*mb.Link] = true
			}
		}
	}
	for _, n := range nics { // a used VLAN or bridge marks its lower device used
		if usedName[n.Name] && n.Parent != "" {
			usedName[n.Parent] = true
		}
	}
	var free []NIC
	for _, n := range nics {
		if n.Type != "ether" || n.Parent != "" || n.Master != "" || n.Name == "lo" || usedName[n.Name] || usedMAC[strings.ToLower(n.MAC)] {
			continue
		}
		if _, err := os.Stat(c.RP("/sys/class/net/" + n.Name + "/device")); err != nil {
			continue // virtual
		}
		free = append(free, n)
	}
	switch len(free) {
	case 1:
		return free[0], nil
	case 0:
		return NIC{}, fmt.Errorf("this box has no free NIC for the HA cable: add one (a direct cable to the second box), or use dmzctl ha convert --ha-vlan")
	}
	var names []string
	for _, n := range free {
		names = append(names, fmt.Sprintf("%s (%s)", n.Name, n.MAC))
	}
	return NIC{}, fmt.Errorf("more than one NIC is free for the HA cable: %s; name it with --ha-nic MAC", strings.Join(names, ", "))
}

// forceBackup settles the second box's old state before anything is installed or replaced (R-CLI-76, R-CLI-112): the state is read again with
// sudo (root's directories are invisible to the first read), a pair secret, pin or seal refuses, and with --force every old configuration file is
// copied to /var/lib/dmz/backup on that box and the paths are printed.
func (x *adder) forceBackup(force bool) error {
	before := stateChecks(x.facts, force)
	out, err := x.remote(30*time.Second, stateRead, nil, true)
	if err != nil {
		return err
	}
	sec, err := sections(out)
	if err != nil {
		return err
	}
	x.facts.readState(sec)
	if after := stateChecks(x.facts, force); fmt.Sprint(after) != fmt.Sprint(before) {
		printLines(x.c, after)
		if failed(after) {
			return fmt.Errorf("the second box is not ready (FAIL above)")
		}
	}
	files := x.facts.existing()
	if !force || len(files) == 0 {
		return nil
	}
	cmd, paths := backupCommand(files, x.c.Now().UTC().Format("20060102T150405Z"))
	if _, err := x.remote(30*time.Second, cmd, nil, true); err != nil {
		return fmt.Errorf("the old configuration of the second box could not be backed up, so nothing was replaced: %v", err)
	}
	x.say("the second box's old configuration is copied to %s (on that box)", strings.Join(paths, ", "))
	return nil
}

// interactive is steps 1 to 7 of R-CLI-76 to R-CLI-78: nothing on this box changes; the second box gets dmzd installed (asked first) and two
// temporary addresses. The returned cleanup undoes the temporary addresses.
func (x *adder) interactive() (func(), error) {
	c := x.c
	var undo []func()
	cleanup := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	// 2. read
	x.say("\nreading the second box (read only)")
	out, err := x.remote(30*time.Second, readScript, nil, false)
	if err != nil {
		return cleanup, err
	}
	if x.facts, err = parseFacts(out); err != nil {
		return cleanup, err
	}
	if same := sameBox(x.facts, x.local); same != "" {
		return cleanup, fmt.Errorf("%s is this box itself (it has this box's NIC %s): name the second box", x.host, same)
	}
	pre := preChecks(x.facts, localArch(), c.Now().Unix(), x.a.Bool("force"))
	printLines(c, pre)
	if failed(pre) {
		return cleanup, fmt.Errorf("the second box is not ready (FAIL above)")
	}
	if s, ok := x.r.(*hassh.Session); ok {
		if err := x.sudo(s); err != nil {
			return cleanup, err
		}
	}
	if err := x.forceBackup(x.a.Bool("force")); err != nil {
		return cleanup, err
	}
	// 3. install
	if err := x.install(); err != nil {
		return cleanup, err
	}
	// the documents with placeholders first: the HA addresses for the temporary session
	conv0, err := ha.Convert(x.cfg, x.opts(Match{}, Facts{}))
	if err != nil {
		return cleanup, err
	}
	pm0, err := model.Resolve(conv0.Primary)
	if err != nil || pm0.Ha == nil || pm0.Ha.Link.Addr == nil {
		return cleanup, fmt.Errorf("the converted primary has no HA address: %v", err)
	}
	x.haLocal = netip.PrefixFrom(pm0.Ha.Link.Addr.Addr, pm0.Ha.Link.Addr.Net.Bits())
	x.haPeer = pm0.Ha.Peer
	// 4. wire match
	haIf := x.local[RoleHA].Name
	if _, err := x.sh(10*time.Second, "ip", "link", "set", "dev", haIf, "up"); err != nil {
		return cleanup, err
	}
	x.say("\nmatching the NICs by the wire: this node sends a marked frame out of its WAN, LAN and HA NIC; the second box says where it saw each")
	heard, err := x.wireMatch()
	if err != nil {
		return cleanup, err
	}
	var probs []string
	x.match, probs = matchNICs(heard, []string{RoleWAN, RoleLAN, RoleHA})
	if len(probs) > 0 {
		for _, p := range probs {
			c.Printf("  FAIL %s\n", p)
		}
		return cleanup, fmt.Errorf("the NICs could not be matched (FAIL above): fix the cabling and run again")
	}
	wire := wireChecks(x.match, x.facts, x.local)
	printLines(c, wire)
	// 7. the documents with the matched MACs
	x.conv, err = ha.Convert(x.cfg, x.opts(x.match, x.facts))
	if err != nil {
		return cleanup, err
	}
	if len(x.conv.Placeholders) > 0 {
		return cleanup, fmt.Errorf("the secondary document still has placeholders: %v", x.conv.Placeholders)
	}
	if x.pm, err = model.Resolve(x.conv.Primary); err != nil {
		return cleanup, err
	}
	if x.sm, err = model.Resolve(x.conv.Secondary); err != nil {
		return cleanup, err
	}
	net := x.netChecks()
	printLines(c, net)
	if failed(net) {
		return cleanup, fmt.Errorf("the network is not ready (FAIL above)")
	}
	// 6. the session over the HA cable
	if err := x.haSession(&undo); err != nil {
		return cleanup, err
	}
	if x.ptext, err = ha.DumpPair(x.conv.Primary, "PRIMARY", x.path); err != nil {
		return cleanup, err
	}
	if x.stext, err = ha.DumpPair(x.conv.Secondary, "SECONDARY", x.path); err != nil {
		return cleanup, err
	}
	cur, _ := config.ReadFile(x.path)
	x.say("\nthis node's gateway.yml becomes (diff):\n%s", cli.UnifiedDiff(string(cur), x.ptext, "standalone", "primary", 3))
	x.say("the second box's /etc/dmz/gateway.yml:\n%s", x.stext)
	for _, n := range x.conv.Notes {
		x.say("note: %s", n)
	}
	x.todo()
	x.say(`
What happens now, without further questions (%d minutes at most; if this session drops, both boxes undo it by themselves):
  1. this node: the HA secrets, a restore point, a timer that puts the standalone config back unless step 5 is reached,
     then the pair config is applied (the NICs are renamed: the LAN and WAN drop for a few seconds)
  2. the second box: the secrets and its config, then its takeover with a %d minute window
  3. both: the pairing (the two codes compared over this session), a second apply for the HA overlay, the HA checks
  4. this node's timer is cancelled, then the second box confirms and only then is released to stand by
  5. both: the pair's API link (dmzctl ha peer setup): the admin overlay and admin.peer, the standby first, each under its rollback window
The second box is held in maintenance (it never takes the LAN address or the WAN) until its confirm; if a step fails it is stopped and
rolled back first, then this node goes back to standalone.%s`, x.window+10, x.window, x.journalNote())
	if !x.ask("\nGo ahead?") {
		return cleanup, fmt.Errorf("not confirmed")
	}
	return cleanup, nil
}

// journalNote is the last question's line about the command journal (Q-HA-36).
func (x *adder) journalNote() string {
	if x.noJournal {
		return "\n--no-journal: the command journal stays as it is on both boxes."
	}
	return "\nThe command journal (dmzctl journal) goes on on both boxes and stays on: every dmzctl command and its exit code is recorded (--no-journal leaves it)."
}

// sudo finds how the login becomes root on the second box and checks it once.
func (x *adder) sudo(s *hassh.Session) error {
	switch {
	case x.facts.Root:
		s.SetSudo("root", nil)
	case x.facts.SudoNoPasswd:
		s.SetSudo("nopasswd", nil)
	default:
		tty, err := ttyIn()
		if err != nil {
			return fmt.Errorf("sudo on the second box needs its password and there is no terminal to ask on: %v", err)
		}
		defer tty.Close()
		fmt.Fprintf(x.c.Stderr, "sudo password of %s on %s (asked once, kept in memory only): ", s.Login(), x.host)
		pw, err := secret.ReadHidden(tty)
		fmt.Fprintln(x.c.Stderr)
		if err != nil {
			return err
		}
		s.SetSudo("password", []byte(pw))
	}
	if _, err := x.remote(30*time.Second, "true", nil, true); err != nil {
		return fmt.Errorf("%w (%v)", hassh.ErrNoSudo, err)
	}
	return nil
}

// netChecks are the checks that need the documents: the planned addresses are free on the LAN.
func (x *adder) netChecks() []Line {
	var out []Line
	if len(x.sm.Lans) > 0 && x.sm.Lans[0].Addr != nil {
		a := x.sm.Lans[0].Addr.Addr.String()
		r := x.c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"arping", "-D", "-c", "2", "-w", "3", "-I", x.local[RoleLAN].Name, a}})
		out = append(out, lanAddrLine(a, r, x.facts.NICs))
	}
	return out
}

// lanAddrLine judges the duplicate address probe of the second box's planned LAN address (R-CLI-78). Only another holder may not answer: the second
// box that already has its planned address (the admin reached it there) is the address's rightful owner, not a conflict.
func lanAddrLine(a string, r cli.Result, nics []NIC) Line {
	if r.Err == nil {
		return Line{Pass, "the second box's LAN address " + a + " is free"}
	}
	if !strings.Contains(r.Err.Error(), "exit status 1") {
		return Line{Warn, "could not check that " + a + " is free (arping: " + r.Err.Error() + ")"}
	}
	macs := addrwatch.ReplyMACs(r.Stdout, a)
	var own, other []string
	for _, mac := range macs {
		if n := nicByMAC(nics, mac); n != "" {
			own = append(own, n+" "+mac)
		} else {
			other = append(other, mac)
		}
	}
	switch {
	case len(other) > 0:
		return Line{Fail, "the second box's planned LAN address " + a + " answers on the LAN from " + strings.Join(other, ", ") +
			", which is not the second box: something else uses it"}
	case len(own) > 0:
		return Line{Pass, "the second box's LAN address " + a + " is already the second box's (" + strings.Join(own, ", ") + "), nothing else answers"}
	default:
		return Line{Fail, "the second box's planned LAN address " + a + " answers on the LAN: something else uses it"}
	}
}

// nicByMAC is the name of the second box's NIC with this MAC, "" when it has none.
func nicByMAC(nics []NIC, mac string) string {
	for _, n := range nics {
		if strings.EqualFold(n.MAC, mac) {
			return n.Name
		}
	}
	return ""
}

// todo prints what the admin must do outside the two boxes (R-CLI-78).
func (x *adder) todo() {
	for _, t := range todoLines(x.m, x.pm, x.sm) {
		x.say("\nTO DO %s", t)
	}
}

// todoLines are the changes outside the two boxes: relays and BGP/OSPF peers learn both nodes' own addresses (R-CLI-78, R-CLI-81).
func todoLines(m, pm, sm *model.Model) []string {
	var own []string
	if len(pm.Lans) > 0 && pm.Lans[0].Addr != nil {
		own = append(own, pm.Lans[0].Addr.Addr.String())
	}
	if len(sm.Lans) > 0 && sm.Lans[0].Addr != nil {
		own = append(own, sm.Lans[0].Addr.Addr.String())
	}
	var out []string
	for _, l := range m.Lans {
		if len(l.Dhcp.RelaySubnets) > 0 {
			out = append(out, fmt.Sprintf("on your DHCP relays (Q-DHCP-4): point each relay at BOTH nodes' own LAN addresses, %s, not at %s. "+
				"Until you do, relayed clients get no lease once the pair is up.", strings.Join(own, " and "), pm.Ha.VipLan.Addr))
			break
		}
	}
	// R-CLI-83: both nodes speak BGP (R-RTG-8), so every peer gets both nodes' own addresses, and the address it has today is the VIP now
	if m.Bird != nil && len(own) == 2 {
		out = append(out, fmt.Sprintf("on the BGP/OSPF peers of your own BIRD configuration (%s): add both nodes' own LAN addresses, %s (primary) and %s (secondary), "+
			"as neighbors; %s is now the shared VIP (docs/admin/FIELD-OPERATIONS.md 4b).", m.Bird.ConfigFile, own[0], own[1], pm.Ha.VipLan.Addr))
	}
	if m.Routing != nil && m.Routing.BGP != nil && pm.Routing != nil && pm.Routing.BGP != nil && sm.Routing != nil && sm.Routing.BGP != nil {
		for i, n := range m.Routing.BGP.Neighbors {
			if i >= len(pm.Routing.BGP.Neighbors) || i >= len(sm.Routing.BGP.Neighbors) {
				break
			}
			old, p, s := bgpLocal(m, n), bgpLocal(pm, pm.Routing.BGP.Neighbors[i]), bgpLocal(sm, sm.Routing.BGP.Neighbors[i])
			if !old.IsValid() || !p.IsValid() || !s.IsValid() || p == s {
				out = append(out, fmt.Sprintf("on your BGP peer %s (%s): add both nodes' own addresses toward it as neighbors; dmzctl cannot name them "+
					"(docs/admin/FIELD-OPERATIONS.md 4b).", n.Name, n.Address))
				continue
			}
			out = append(out, fmt.Sprintf("on your BGP peer %s (%s): add both nodes' own addresses, %s (primary) and %s (secondary), as neighbors; "+
				"%s, the address it peers with today, is now the shared VIP (docs/admin/FIELD-OPERATIONS.md 4b).", n.Name, n.Address, p, s, old))
		}
	}
	return out
}

// bgpLocal is this node's address of a BGP neighbor's session (R-CLI-83): its source (an address, or a zone's address), else the address of the
// interface the session arrives on (Q-RTG-2); invalid when none is known (a DHCP WAN).
func bgpLocal(m *model.Model, n model.BGPNeighbor) netip.Addr {
	dev := m.NeighborDev(n)
	if n.Source != "" {
		if a, err := netip.ParseAddr(n.Source); err == nil {
			return a
		}
		dev = ""
		for _, l := range m.Lans {
			if l.Zone == n.Source || l.Name == n.Source {
				dev = l.Name
			}
		}
	}
	for _, l := range m.Lans {
		if l.Name == dev && l.Addr != nil {
			return l.Addr.Addr
		}
	}
	if dev != "" && m.Wan != nil && dev == m.Wan.Name && m.Wan.Addr != nil {
		return m.Wan.Addr.Addr
	}
	return netip.Addr{}
}

// wireMatch runs the listener on the second box while this node sends its frames.
func (x *adder) wireMatch() (Heard, error) {
	nonce := NewNonce()
	const secs = 8
	type res struct {
		out string
		err error
	}
	done := make(chan res, 1)
	go func() {
		o, err := x.remote(time.Duration(secs+30)*time.Second, fmt.Sprintf("dmzctl ha add --listen %d --nonce %s", secs, nonce), nil, true)
		done <- res{o, err}
	}()
	time.Sleep(probeWait)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for _, role := range []string{RoleWAN, RoleLAN, RoleHA} {
		wg.Add(1)
		go func(role string) {
			defer wg.Done()
			if err := probeSend(x.local[role].Name, nonce, role, 200*time.Millisecond, stop); err != nil {
				errs <- err
			}
		}(role)
	}
	rs := <-done
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		return nil, err
	}
	if rs.err != nil {
		return nil, fmt.Errorf("the listener on the second box: %v", rs.err)
	}
	var lr listenResult
	if err := json.Unmarshal([]byte(lastLine(rs.out)), &lr); err != nil {
		return nil, fmt.Errorf("the listener's answer cannot be read: %v", err)
	}
	return lr.Heard, nil
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return ls[len(ls)-1]
}

// haSession puts the temporary HA addresses on both ends and moves the session onto the HA cable, whose addresses survive both nodes' renames.
func (x *adder) haSession(undo *[]func()) error {
	haIf := x.local[RoleHA].Name
	if _, err := x.sh(10*time.Second, "ip", "addr", "replace", x.haLocal.String(), "dev", haIf); err != nil {
		return err
	}
	*undo = append(*undo, func() { _, _ = x.sh(10*time.Second, "ip", "addr", "del", x.haLocal.String(), "dev", haIf) })
	peer := netip.PrefixFrom(x.haPeer, x.haLocal.Bits()).String()
	sIf := x.match[RoleHA]
	if _, err := x.remote(20*time.Second, fmt.Sprintf("ip link set dev %s up && ip addr replace %s dev %s", sIf, peer, sIf), nil, true); err != nil {
		return err
	}
	*undo = append(*undo, func() {
		_, _ = x.remote(20*time.Second, fmt.Sprintf("ip addr del %s dev %s", peer, sIf), nil, true)
	})
	ok := false
	for i := 0; i < 5 && !ok; i++ {
		_, err := x.sh(5*time.Second, "ping", "-c", "1", "-W", "1", x.haPeer.String())
		ok = err == nil
	}
	if !ok {
		return fmt.Errorf("the HA cable does not carry traffic: %s does not answer %s", x.haPeer, x.haLocal.Addr())
	}
	x.say("  pass the HA cable carries traffic (%s <-> %s)", x.haLocal.Addr(), x.haPeer)
	if s, ok := x.r.(*hassh.Session); ok {
		if err := s.PinHost(x.host, x.haPeer.String()); err != nil {
			return err
		}
		x.say("\nopening the session over the HA cable (%s); everything after this runs over it", x.haPeer)
		if err := s.OpenMaster(x.c.Ctx, x.haPeer.String()); err != nil {
			return err
		}
	}
	return nil
}

// state is what the primary records about a run (for --revert and for the admin).
type state struct {
	Started   string `json:"started"`
	Secondary string `json:"secondary"`
	Stage     string `json:"stage"`
}

func (x *adder) record(stage string) {
	raw, _ := json.Marshal(state{Started: x.c.Now().Format(time.RFC3339), Secondary: x.host, Stage: stage})
	_ = os.WriteFile(x.c.RP(StateFile), raw, 0o600)
}

// bringUp is steps 8 to 11 (R-CLI-80). The terminal may go away: SIGHUP is ignored and everything is also written to a log.
func (x *adder) bringUp() int {
	c := x.c
	signal.Ignore(syscall.SIGHUP)
	if err := os.MkdirAll(c.RP(LogDir), 0o755); err == nil {
		lp := c.RP(LogDir + "/ha-add-" + c.Now().Format("20060102-150405") + ".log")
		if f, err := os.OpenFile(lp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			defer f.Close()
			c.Stdout, c.Stderr = io.MultiWriter(f, c.Stdout), io.MultiWriter(f, c.Stderr)
			x.say("log: %s", lp)
		}
	}
	w := x.window
	// 8. the primary
	if err := os.MkdirAll(c.RP(StateDir), 0o700); err != nil {
		return c.Fail(err)
	}
	cur, err := config.ReadFile(x.path)
	if err != nil {
		return c.Fail(err)
	}
	if err := os.WriteFile(c.RP(StandaloneFile), cur, 0o600); err != nil {
		return c.Fail(err)
	}
	x.record("primary")
	if !x.noJournal { // Q-HA-36: this run and everything after it is recorded here; the second box switches its own on at --receive
		if err := journal.SwitchOn(c.Root(), c.Now(), "ha add"); err != nil {
			x.say("note: the command journal could not be switched on here: %v", err)
		} else {
			journalThisRun(c)
			x.say("journal: on (dmzctl journal show)")
		}
	}
	restorepoint.Safe(c.Root(), "ha-add", c.Now(), c.Stderr, restorepoint.Options{})
	if d, err := bootstrap.EnsurePrimarySecrets(c, x.pm); err != nil {
		return c.Failf("the HA secrets: %v\nnothing was changed on this box", err)
	} else {
		x.say("secrets: %s", d)
	}
	if _, err := x.sh(15*time.Second, "systemd-run", "--unit="+DeadMan, fmt.Sprintf("--on-active=%dm", w+10), "/usr/bin/dmzctl", "ha", "add", "--revert"); err != nil {
		return c.Failf("cannot arm the timer that would undo this, so nothing was changed: %v", err)
	}
	x.say("armed %s: in %d minutes this node goes back to its standalone config unless this run finishes", DeadMan, w+10)
	x.say("\napplying the pair config on this node (the NICs are renamed now)")
	if rc := applyDoc(c, []byte(x.ptext), cli.ApplyOpts{Vars: []string{"dmz_rename_links=true"}, NoPoint: true, NodeWritable: true}); rc != 0 {
		return x.fail("the pair config did not apply on this node")
	}
	if err := x.waitPrimary(); err != nil {
		return x.fail(err.Error())
	}
	// 9. the secondary
	x.record("secondary")
	bundle, hashes, err := bootstrap.PrimaryBundle(c, x.pm, x.conv.Secondary)
	if err != nil {
		return x.fail(err.Error())
	}
	recv, _ := json.Marshal(receive{Doc: x.stext, Bundle: bundle, Hashes: hashes, From: x.haLocal.Addr().String(), Journal: !x.noJournal})
	if _, err := x.remote(60*time.Second, "dmzctl ha add --receive", recv, true); err != nil {
		return x.fail("the second box did not take its config and secrets: " + err.Error())
	}
	x.takeover = true // from here a failure stops the second box first (Q-HA-37)
	if _, err := x.remote(120*time.Second, fmt.Sprintf("dmzctl host takeover --rename-links --window %d", w), nil, true); err != nil {
		return x.fail("the takeover on the second box did not start: " + err.Error())
	}
	if err := x.waitTakeover(time.Duration(w) * time.Minute); err != nil {
		return x.fail(err.Error())
	}
	// 10. pairing and the HA checks
	x.record("pair")
	if err := x.pair(); err != nil {
		return x.fail(err.Error())
	}
	if err := x.overlay(); err != nil {
		return x.fail(err.Error())
	}
	if err := x.waitPair(time.Duration(w) * time.Minute); err != nil {
		return x.fail(err.Error())
	}
	// 11. the safe order: this node's way back goes first, then the second box confirms
	if _, err := x.sh(15*time.Second, "systemctl", "stop", DeadMan+".timer"); err != nil {
		return x.fail("cannot cancel this node's timer: " + err.Error())
	}
	if _, err := x.remote(60*time.Second, "dmzctl host confirm", nil, true); err != nil {
		c.Printf("\nthis node is the primary of the pair now, but the second box did not confirm: %v\nIt rolls back by itself at the end of its window "+
			"(it is held in maintenance until then and takes nothing); run dmzctl ha add again.\n", err)
		return 1
	}
	// 12. only a confirmed second box is released to stand by (Q-HA-37)
	x.record("release")
	if err := x.release(time.Duration(w) * time.Minute); err != nil {
		c.Printf("\nthe pair is confirmed and this node is its primary, but the second box is not standing by: %v\nIt stays in maintenance and takes "+
			"nothing over. On it: dmzctl ha maintenance off, then dmzctl ha status.\n", err)
		return 1
	}
	// R-HA-53: pairing is complete and this node is the primary (the config's role, not the VRRP state): seal it against accidents
	if _, err := sealflag.AutoSeal(c.RP(paths.HASealFile), c.RP(paths.HAPairLog), x.pm.Ha.Role, "ha add", c.Now()); err != nil {
		x.say("note: the seal could not be set: %v (dmzctl ha seal on)", err)
	} else {
		x.say("seal: on for this node, the primary (dmzctl ha seal off before changing the pair's secrets)")
	}
	// 13. the pair's API link (R-OVL-5): the admin overlay and admin.peer, by the core of `ha peer setup`, now that both daemons run
	x.record("link")
	x.say("\nsetting up the pair's API link (the admin overlay and admin.peer: config sync, key sync, the peer's checks)")
	if err := linkPeer(x); err != nil {
		c.Printf("\nthe pair is up (this node the primary, the second box BACKUP), but its API link is not: %v\nThe pair itself is not "+
			"changed by this. When the cause is fixed, run on this node: dmzctl ha peer setup\n", err)
		return 1
	}
	x.record("done")
	x.say("\nDone: %s is the primary and %s the secondary of a shared-WAN pair.", x.m.Hostname, x.sm.Hostname)
	x.todo()
	x.say("\nCheck: dmzctl ha status (here and on %s), dmzctl doctor", x.sm.Hostname)
	return 0
}

// fail undoes both boxes now and says what happened. Once its takeover started, the second box is stopped and rolled back first, over the session, so it
// can never hold the LAN address or the WAN beside this node's standalone config (Q-HA-37, report-73); then this node reverts (it does not wait for its timer).
func (x *adder) fail(why string) int {
	c := x.c
	c.Printf("\nSTOPPED: %s\n", why)
	if x.takeover {
		x.stopSecond()
	}
	c.Printf("putting this node back to its standalone config now\n")
	if err := revert(c); err != nil {
		c.Printf("the revert failed: %v\nthe timer %s tries again; or restore by hand: cp %s %s && dmzctl apply -e dmz_rename_links=true\n", err, DeadMan, StandaloneFile, x.path)
		return 1
	}
	if x.takeover {
		c.Printf("this node is standalone again.\n")
	} else {
		c.Printf("this node is standalone again. The second box had not taken over: nothing runs there.\n")
	}
	return 1
}

// stopSecond holds the second box, stops its HA services (keepalived, the guard, conntrackd, the WAN's dhcpcd) and rolls its takeover back, before this node
// reverts (Q-HA-37). A session that is gone is said in capitals, with what to do at the second box's console.
func (x *adder) stopSecond() {
	c := x.c
	c.Printf("stopping the second box first (held in maintenance, its HA services stopped, its takeover rolled back)\n")
	if _, err := x.remote(60*time.Second, stopSecondCmd, nil, true); err != nil {
		c.Printf("\n##############################################################\n#  THE SECOND BOX COULD NOT BE STOPPED: %v\n"+
			"##############################################################\nIt is held in maintenance and should take nothing, but until its window ends (%d minutes at most) it may still "+
			"hold the LAN address or the WAN. At its console run:\n  dmzctl host rollback\nor power it off.\n\n", err, x.window)
		return
	}
	if _, err := x.remote(5*time.Minute, "dmzctl host rollback", nil, true); err != nil {
		c.Printf("  the second box's HA services are stopped; its rollback did not report back (%v): its takeover window rolls it back in any case\n", err)
		return
	}
	c.Printf("  the second box is stopped and rolled back\n")
}

// stopSecondCmd holds the node (the maintenance file is keepalived's track_file, weight 0 on a shared WAN: FAULT) and stops what could hold an address. Each
// unit is stopped on its own: dhcpcd-wan exists only on the node that holds the shared WAN, and systemctl refuses a whole list with a unit it does not
// know (V18). It exits 0, so only a lost session (or a failed hold) is an error.
const stopSecondCmd = "echo 1 > " + paths.HAMaintFile + " && for u in dmz-ha-guard keepalived conntrackd dhcpcd-wan; do systemctl stop $u.service 2>/dev/null; done; true"

// release lets the confirmed second box stand by and waits until it is BACKUP and reaches this node (Q-HA-37).
func (x *adder) release(limit time.Duration) error {
	if _, err := x.remote(30*time.Second, "dmzctl ha maintenance off", nil, true); err != nil {
		return fmt.Errorf("maintenance off: %v", err)
	}
	deadline := time.Now().Add(limit)
	var last string
	for time.Now().Before(deadline) {
		rs, err := x.remote(30*time.Second, "cat "+haState+"; dmzctl ha status", nil, true)
		switch {
		case err != nil:
			last = err.Error()
		case !strings.HasPrefix(strings.TrimSpace(rs), "BACKUP"):
			last = "it is " + firstWord(rs)
		case !strings.Contains(rs, "reachable"):
			last = "it does not reach this node on the HA link"
		default:
			x.say("  pass the second box is released: BACKUP, reaching this node")
			return nil
		}
		time.Sleep(pollEvery)
	}
	return fmt.Errorf("not BACKUP in time (%s)", last)
}

// journalThisRun records the rest of this run in the journal just switched on (as the takeover does for its own run, R-CLI-71).
func journalThisRun(c *cli.Ctx) {
	if c.Journal.Op() != "" {
		return
	}
	c.Journal = journal.Open(c.Root(), c.Env, c.Prog, os.Args[1:], c.Now)
	c.Runner = c.Journal.Wrap(c.Runner)
}

// waitPrimary checks that the lone primary became active: keepalived MASTER, the LAN VIP, a WAN lease, a default route.
func (x *adder) waitPrimary() error {
	vip := x.pm.Ha.VipLan.Addr.String()
	deadline := time.Now().Add(settleWait)
	var last string
	for time.Now().Before(deadline) {
		a, _ := x.sh(10*time.Second, "ip", "-4", "-o", "addr", "show")
		rt, _ := x.sh(10*time.Second, "ip", "-4", "route", "show", "default")
		wanOK := false
		for _, ln := range strings.Split(a, "\n") {
			if f := strings.Fields(ln); len(f) > 3 && f[1] == x.pm.Wan.Name && f[2] == "inet" {
				wanOK = true
			}
		}
		st, _ := os.ReadFile(x.c.RP(haState))
		switch {
		case strings.TrimSpace(string(st)) != "MASTER": // the VIP is the standalone address, so its presence alone does not show that keepalived holds it (report-73)
			last = "keepalived is not MASTER yet (" + firstWord(string(st)) + ")"
		case !strings.Contains(a, " "+vip+"/"):
			last = "the LAN address " + vip + " is not up yet"
		case !wanOK:
			last = "no WAN lease on " + x.pm.Wan.Name + " yet"
		case strings.TrimSpace(rt) == "":
			last = "no default route yet"
		default:
			x.say("  pass this node is active: LAN %s, WAN lease on %s, default route", vip, x.pm.Wan.Name)
			return nil
		}
		time.Sleep(pollEvery)
	}
	return fmt.Errorf("this node did not become active as the lone primary: %s", last)
}

// waitTakeover polls the second box until its takeover is done (the session may drop while its NICs are renamed: that is retried).
func (x *adder) waitTakeover(limit time.Duration) error {
	deadline := time.Now().Add(limit)
	var last string
	for time.Now().Before(deadline) {
		out, err := x.remote(30*time.Second, "dmzctl host status", nil, true)
		if err == nil {
			st := statusField(out, "state")
			switch st {
			case "done":
				x.say("  pass the second box's takeover is done (waiting for its confirm)")
				return nil
			case "rolled-back", "failed":
				return fmt.Errorf("the second box's takeover %s:\n%s", st, out)
			}
			last = "state " + st
		} else {
			last = err.Error()
		}
		time.Sleep(pollEvery)
	}
	return fmt.Errorf("the second box's takeover did not finish in time (%s)", last)
}

func statusField(out, key string) string {
	for _, ln := range strings.Split(out, "\n") {
		if f := strings.Fields(ln); len(f) >= 2 && f[0] == key {
			return f[1]
		}
	}
	return ""
}

var codeRE = regexp.MustCompile(`(?m)^code\s+(\d{3} \d{3})\s*$`)

// pair runs `ha pair` on both nodes at once and compares the two codes itself: both outputs reach it over channels it trusts (this node, and the
// session whose host key the admin confirmed), which is what the admin's comparison of two consoles proves (R-CLI-79).
func (x *adder) pair() error {
	const cmd = "systemctl stop dmz-ha-guard; dmzctl ha pair --yes --timeout 90; rc=$?; systemctl start dmz-ha-guard; exit $rc"
	var wg sync.WaitGroup
	var lo, ro string
	var lerr, rerr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		r := x.c.ExecRaw(150*time.Second, apply.Cmd{Shell: cmd})
		lo, lerr = r.Stdout, r.Err
	}()
	go func() { defer wg.Done(); ro, rerr = x.remote(150*time.Second, cmd, nil, true) }()
	wg.Wait()
	if lerr != nil || rerr != nil {
		return fmt.Errorf("the pairing failed: here %v, on the second box %v", lerr, rerr)
	}
	lc, rc := codeRE.FindStringSubmatch(lo), codeRE.FindStringSubmatch(ro)
	if lc == nil || rc == nil || lc[1] != rc[1] {
		return fmt.Errorf("the pairing codes differ (here %v, second box %v): something else answered on the HA cable; nothing is confirmed", lc, rc)
	}
	x.say("  pass paired: both nodes show code %s", lc[1])
	return nil
}

// overlay applies both documents again once both pins exist: the HA overlay is rendered from the pin (Q-HA-9), so the first applies could not have it.
// Both run in-process with the NICs' names unchanged; the second box's daemon starts only at its confirm (R-CLI-72).
func (x *adder) overlay() error {
	if rc := applyDoc(x.c, []byte(x.ptext), cli.ApplyOpts{Vars: []string{"dmz_rename_links=true"}, NoPoint: true, NodeWritable: true}); rc != 0 {
		return fmt.Errorf("the apply after the pairing failed on this node")
	}
	if _, err := x.remote(10*time.Minute, "dmzctl apply -e dmz_rename_links=true", nil, true); err != nil {
		return fmt.Errorf("the apply after the pairing failed on the second box: %v", err)
	}
	return nil
}

// waitPair waits until this node is MASTER and the second box held (in maintenance, not MASTER: Q-HA-37), each seeing the other on the HA link.
func (x *adder) waitPair(limit time.Duration) error {
	deadline := time.Now().Add(limit)
	var last string
	for time.Now().Before(deadline) {
		ls, _ := os.ReadFile(x.c.RP(haState))
		hs, _ := x.sh(20*time.Second, "dmzctl", "ha", "status")
		rs, rerr := x.remote(30*time.Second, "cat "+haState+"; dmzctl ha status", nil, true)
		switch {
		case strings.TrimSpace(string(ls)) != "MASTER":
			last = "this node is not MASTER yet (" + strings.TrimSpace(string(ls)) + ")"
		case !strings.Contains(hs, "reachable"):
			last = "this node does not reach the peer on the HA link yet"
		case rerr != nil:
			last = "the second box: " + rerr.Error()
		case firstWord(rs) == "MASTER":
			return fmt.Errorf("the second box is MASTER although it is held in maintenance: two nodes may hold the LAN address and the WAN")
		case !strings.Contains(rs, "maintenance  ON"):
			last = "the second box is not held in maintenance"
		case !strings.Contains(rs, "reachable"):
			last = "the second box does not reach this node on the HA link yet"
		default:
			x.say("  pass the pair is up: this node MASTER, the second box held (%s, in maintenance until its confirm), each reaches the other", firstWord(rs))
			return nil
		}
		time.Sleep(pollEvery)
	}
	return fmt.Errorf("the pair did not come up in time (%s)", last)
}

// haState is keepalived's state of this node (paths.HAStateFile).
const haState = "/run/dmz/ha.state"

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return "no state"
}

// ---- on the second box: --listen and --receive

type listenResult struct {
	Heard Heard    `json:"heard"`
	Up    []string `json:"up"`
}

// runListen brings the Ethernet NICs up, listens for the probe frames and puts back down what it brought up (R-CLI-78).
func runListen(c *cli.Ctx, a *cli.Args) int {
	nonce := a.Str("nonce")
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(nonce) {
		return c.Failf("--nonce: 16 hex digits")
	}
	nics, err := localNICs(c)
	if err != nil {
		return c.Fail(err)
	}
	var up []string
	for _, n := range nics {
		if n.Type == "ether" && n.Parent == "" && n.Name != "lo" && n.State == "DOWN" && !contains(n.Flags, "UP") {
			if r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "link", "set", "dev", n.Name, "up"}}); r.Err == nil {
				up = append(up, n.Name)
			}
		}
	}
	if len(up) > 0 {
		time.Sleep(3 * time.Second) // carrier negotiation
	}
	heard, err := listen(nonce, time.Duration(a.Int("listen"))*time.Second)
	for _, n := range up {
		c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "link", "set", "dev", n, "down"}})
	}
	if err != nil {
		return c.Fail(err)
	}
	raw, _ := json.Marshal(listenResult{Heard: heard, Up: up})
	c.Println(string(raw))
	return 0
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// receive is what the primary sends the second box (docs/contracts/ha-add.md section 5).
type receive struct {
	Doc    string            `json:"doc"`
	Bundle json.RawMessage   `json:"bundle"`
	Hashes map[string]string `json:"hashes"`
	From   string            `json:"from"`
	// Journal switches the second box's command journal on before its takeover (Q-HA-36).
	Journal bool `json:"journal,omitempty"`
}

// runReceive writes the secondary's document and the pair's secrets, verified against the primary's hashes (R-CLI-79). stdin is the JSON.
func runReceive(c *cli.Ctx, a *cli.Args) int {
	var rv receive
	if err := json.NewDecoder(io.LimitReader(c.Stdin, 4<<20)).Decode(&rv); err != nil {
		return c.Failf("ha add --receive: cannot read what the primary sent: %v", err)
	}
	doc, err := config.Parse([]byte(rv.Doc))
	if err != nil {
		return c.Failf("the document: %v", err)
	}
	m, err := model.Resolve(doc)
	if err != nil || m.Ha == nil || m.Ha.IsPrimary() {
		return c.Failf("the document is not a secondary's: %v", err)
	}
	path := c.ConfigPath(a)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return c.Fail(err)
	}
	if err := config.WriteFile(path, []byte(rv.Doc), 0o640, config.WriteOpts{NodeWritable: true}); err != nil { // R-CFG-60: ha add writes node.yml
		return c.Fail(err)
	}
	done, err := bootstrap.ReceiveBundle(c, m, doc, rv.Bundle, rv.Hashes, rv.From)
	if err != nil {
		return c.Fail(err)
	}
	// Q-HA-37: held in maintenance before its takeover starts keepalived, so this box never takes the shared addresses until ha add releases it after the
	// confirm (on a shared WAN the maintenance track_file has weight 0: FAULT). The apply seeds the file only when it is missing.
	hold := c.RP(paths.HAMaintFile)
	if err := os.MkdirAll(filepath.Dir(hold), 0o755); err != nil {
		return c.Fail(err)
	}
	if err := os.WriteFile(hold, []byte("1\n"), 0o644); err != nil {
		return c.Failf("cannot hold this box in maintenance: %v", err)
	}
	done = append(done, "held in maintenance until the confirm")
	if rv.Journal {
		if err := journal.SwitchOn(c.Root(), c.Now(), "ha add --receive"); err != nil {
			return c.Failf("cannot switch the command journal on: %v", err)
		}
		done = append(done, "the command journal is on")
	}
	c.Printf("wrote %s; %s; every secret identical to the primary's (sha256)\n", path, strings.Join(done, ", "))
	return 0
}

// ---- on the primary: --revert

// runRevert is the dead-man's command and the immediate undo: the standalone document back, applied with the NICs renamed back.
func runRevert(c *cli.Ctx, _ *cli.Args) int {
	if err := revert(c); err != nil {
		return c.Fail(err)
	}
	c.Println("this node is standalone again (" + StandaloneFile + " applied)")
	return 0
}

func revert(c *cli.Ctx) error {
	doc, err := os.ReadFile(c.RP(StandaloneFile))
	if err != nil {
		return fmt.Errorf("no standalone config to put back: %v", err)
	}
	// the pair's VIP is the standalone LAN address: keepalived must be gone before networkd puts the address back, or keepalived's exit deletes it
	// (V16). The apply then removes the HA units' files.
	c.ExecRaw(60*time.Second, apply.Cmd{Argv: []string{"systemctl", "stop", "dmz-ha-guard.service", "keepalived.service", "conntrackd.service"}})
	if rc := applyDoc(c, doc, cli.ApplyOpts{Vars: []string{"dmz_rename_links=true"}, NoPoint: true, NodeWritable: true}); rc != 0 {
		return fmt.Errorf("the standalone config did not apply")
	}
	if parsed, err := config.Parse(doc); err == nil {
		if m, err := model.Resolve(parsed); err == nil {
			argv := []string{"networkctl", "reconfigure", m.Wan.Name}
			for _, l := range m.Lans {
				argv = append(argv, l.Name)
			}
			c.ExecRaw(30*time.Second, apply.Cmd{Argv: argv}) // every address of the standalone document, whatever the HA services did meanwhile
		}
	}
	c.ExecRaw(15*time.Second, apply.Cmd{Argv: []string{"systemctl", "stop", DeadMan + ".timer"}})
	raw, _ := json.Marshal(state{Started: c.Now().Format(time.RFC3339), Stage: "reverted"})
	_ = os.WriteFile(c.RP(StateFile), raw, 0o600)
	return nil
}

// ---- the real session

// openSSH confirms the host key and opens the first master connection (R-CLI-76 step 1).
func openSSH(x *adder, login, host string) (Remote, error) {
	s, err := hassh.Open(x.c, login, host, hassh.Options{What: "the second box", DirPrefix: "dmz-ha-add-", Ask: x.ask})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// sameBox names a MAC the second box shares with this one: the target is this box itself (a typo, or an address that leads back here).
func sameBox(f Facts, local map[string]NIC) string {
	for _, n := range f.Ethers() {
		for _, l := range local {
			if l.MAC != "" && strings.EqualFold(n.MAC, l.MAC) {
				return l.Name + " " + l.MAC
			}
		}
	}
	return ""
}
