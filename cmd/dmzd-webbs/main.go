// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-webbs is the web bootstrap (Q-API-2): a browser form on the firewall box for the first gateway.yml. It is a separate
// program, side-loaded next to dmzd; it changes no part of the core.
//
//	dmzd-webbs [--listen 127.0.0.1:8444] [--out DIR]   run as a regular user; prints a one-time code
//	sudo dmzd-webbs install FILE [--replace]           install a validated draft as /etc/dmz/gateway.yml
//	dmzd-webbs terraform [--dir DIR] FILE...           write a Terraform plan for one or two node files (R-WEB-62)
//	dmzd-webbs status                                  where the session stands, read-only (R-WEB-53)
//	dmzd-webbs log [-n N]                              the last N lines of the activity log in ~/.dmzd (R-WEB-41)
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs/tfplan"
)

func main() {
	banner.Main("dmzd-webbs")
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmzd-webbs %s\n", version.Version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "completion" { // R-CLI-69
		if len(os.Args) != 3 || os.Args[2] != "bash" {
			fmt.Fprintln(os.Stderr, "usage: dmzd-webbs completion bash")
			os.Exit(2)
		}
		fmt.Print(completionScript())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "install" {
		os.Exit(install(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "terraform" {
		os.Exit(terraform(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "status" { // R-WEB-53: no root, reads the files of the operating user
		os.Exit(showStatus())
	}
	if len(os.Args) > 1 && os.Args[1] == "log" {
		os.Exit(showLog(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "--workstation" { // R-WEB-56
		os.Exit(workstation(os.Args[2:]))
	}
	workstationHint()
	os.Exit(serve(os.Args[1:]))
}

// act is the operator's activity log (R-WEB-41); nil logs nothing. fail records every error it reports.
var act *webbs.Activity

// showLog prints the last N lines of the log. It needs no privilege.
func showLog(args []string) int {
	fs := flag.NewFlagSet("dmzd-webbs log", flag.ExitOnError)
	n := fs.Int("n", 50, "how many of the last lines to show")
	if clicomplete.Stop(fs) {
		return 0
	}
	_ = fs.Parse(args)
	home, err := webbs.SystemHome()
	if err != nil {
		return fail(err)
	}
	lines, err := webbs.TailLog(home, *n)
	if err != nil {
		return fail(fmt.Errorf("no activity log yet (%w)", err))
	}
	for _, l := range lines {
		fmt.Println(l)
	}
	return 0
}

// showStatus prints the status of the last run (R-WEB-53); it changes nothing and needs no privilege.
func showStatus() int {
	home, err := webbs.SystemHome()
	if err != nil {
		return fail(err)
	}
	webbs.RunStatus(os.Stdout, home, webbs.StatusOpts{})
	return 0
}

func serve(args []string) (code int) {
	fs := flag.NewFlagSet("dmzd-webbs", flag.ExitOnError)
	listen := fs.String("listen", "", "address to listen on; without it the console asks (loopback is the first choice)")
	network := fs.Bool("network", false, "allow a network address in --listen (an interface, or 0.0.0.0 for all of them)")
	out := fs.String("out", ".", "folder the draft gateway.yml is written to")
	pairOn := fs.String("pair", "", "interfaces to look for the other node of a pair on, comma separated (the interface chosen at the menu is used without it)")
	fix := fs.Bool("fix", false, "when pairing cannot start because of the machine's network setup, show the commands that fix it and offer to run them with sudo (it asks first)")
	applyAPI := fs.String("apply-api", "", "the daemon's provisioning listener (R-WEB-73; set by dmzctl provision start with the apply-token credential)")
	announce := fs.String("announce", "", "write the webbs and pairing codes to this file (R-WEB-59; webbs mode: /run/dmz/webbs-mode) and tell the consoles when pairing starts and ends")
	announceUntil := fs.String("announce-until", "", "when webbs mode ends (RFC 3339), named in the message to the consoles")
	var nodes []string
	fs.Func("node", "a peer to pair with, as an address, host name or ADDR:PORT (repeat it for several; this machine's own address is ignored, so every node can be given the same list)", func(v string) error {
		nodes = append(nodes, v)
		return nil
	})
	if clicomplete.Stop(fs) {
		return 0
	}
	_ = fs.Parse(args)
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "dmzd-webbs: run it as a regular user; the install step asks for sudo itself")
		return 1
	}
	state, err := stateDir()
	if err != nil {
		return fail(err)
	}
	if home, err := webbs.SystemHome(); err != nil { // R-WEB-41: the log lives in the operating user's ~/.dmzd
		fmt.Printf("no activity log: %v\n", err)
	} else if act, err = webbs.OpenActivity(home); err != nil {
		fmt.Printf("no activity log: %v\n", err)
		act = nil
	}
	if l := act.LastTime(); l != "" { // R-WEB-42: never blocks the start
		fmt.Println(l)
	}
	act.Step(webbs.StepStarted, "")
	defer func() { act.End(code) }()
	addr := *listen
	netOK := *network
	var pairIfaces []string
	for _, n := range strings.Split(*pairOn, ",") {
		if n = strings.TrimSpace(n); n != "" {
			pairIfaces = append(pairIfaces, n)
		}
	}
	if len(nodes) > 0 { // R-WEB-34: the --node addresses are looked up against this machine's interfaces first
		seenIf := map[string]bool{}
		for _, n := range pairIfaces {
			seenIf[n] = true
		}
		for _, m := range webbs.MatchNodeIfaces(nodes, webbs.SystemIfaceAddrs()) {
			fmt.Println(webbs.DescribeMatch(m))
			if !seenIf[m.Iface] {
				seenIf[m.Iface] = true
				pairIfaces = append(pairIfaces, m.Iface)
			}
		}
	}
	in := bufio.NewReader(os.Stdin)
	if addr == "" {
		choice, err := webbs.Choose(in, os.Stdout, consoleChoices())
		if err != nil {
			return fail(err)
		}
		addr, netOK = choice.Addr, choice.Network
		pairIfaces = append(pairIfaces, choice.Ifaces...)
		if choice.Network {
			fmt.Printf("listening on a network address: anyone who can reach %s can try the one-time code\n", addr)
		}
	}
	act.Event("start", "version", version.Version, "listen", addr, "network", fmt.Sprint(netOK), "pair", strings.Join(pairIfaces, ","), "nodes", fmt.Sprint(len(nodes)))
	var srv *webbs.Server
	ready, readyOnce := make(chan struct{}), sync.Once{}
	applyToken := ""
	if *applyAPI != "" { // R-SEC-48: the token comes only from the unit's credential, never a flag or the environment
		if b, err := os.ReadFile(filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "apply-token")); err == nil && os.Getenv("CREDENTIALS_DIRECTORY") != "" {
			applyToken = strings.TrimSpace(string(b))
		} else {
			fmt.Fprintln(os.Stderr, "dmzd-webbs: --apply-api without the apply-token credential: the page saves drafts only")
		}
	}
	srv, err = webbs.New(webbs.Options{
		ApplyAPI:   *applyAPI,
		ApplyToken: applyToken,
		Listen:     addr,
		Network:    netOK,
		OutDir:     *out,
		StateDir:   state,
		Activity:   act,
		PairIfaces: pairIfaces,
		PairNodes:  nodes,
		PairUp: func(code string) { // R-WEB-25: the interface was fixed while the program ran
			fmt.Printf("pairing is now offered. Pairing code (for the other node): %s\n  to set up a pair from this console, type: pair   (or use Find peer in the browser)\n", code)
		},
		Ready: func(fp string) {
			info := webbs.ReadyInfo{Version: version.Version, Addr: addr, Network: netOK, Fingerprint: fp, LoginCode: srv.Code(), FixFlag: *fix}
			if p := srv.Pairing(); p == nil {
				info.NoPairing = true
			} else {
				info.Nodes, info.NodeProblems = p.Nodes(), p.NodeProblems()
				if err := srv.PairError(); err != nil {
					info.PairErr = err
				} else {
					info.PairOn, info.PairCode = true, p.Code()
				}
			}
			fmt.Print(webbs.RenderReady(info))
			readyOnce.Do(func() { close(ready) })
		},
	})
	if err != nil {
		return fail(err)
	}
	act.Redact(srv.Code())
	if p := srv.Pairing(); p != nil {
		act.Redact(p.Code())
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *announce != "" { // R-WEB-59
		an := &webbs.Announcer{Path: *announce, Wall: wallAll}
		an.Until, _ = time.Parse(time.RFC3339, *announceUntil)
		defer an.Close()
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				if err := an.Update(srv.AnnounceState()); err != nil {
					fmt.Fprintf(os.Stderr, "dmzd-webbs: announce: %v\n", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	// one reader of the console for the whole run: the pairing dialog and the install question both take their answers from it.
	// R-WEB-39: it is paused while a child that needs the terminal runs (runSudo), so the child gets the keystrokes.
	pre, _ := in.Peek(in.Buffered())
	con := webbs.NewConsole(os.Stdin, pre)
	defer con.Close()
	lines := con.Lines()
	runSudo := func(argv []string) error {
		con.Pause()
		defer con.Resume()
		return runAttached(argv)
	}
	// R-WEB-40: every wait for an answer also ends with its context, so a dialog can never hold up the shutdown or the steps after the save.
	askCtx := func(c context.Context, prompt string) (string, bool) {
		fmt.Print(prompt)
		select {
		case <-c.Done():
			return "", false
		case l, ok := <-lines:
			return l, ok
		}
	}
	ask := func(prompt string) (string, bool) { return askCtx(ctx, prompt) }
	watchCtx, stopWatch := context.WithCancel(ctx)
	watched := make(chan struct{})
	askWatch := func(prompt string) (string, bool) { return askCtx(watchCtx, prompt) }
	offerFix := func() {
		cmds := webbs.FixCommands(srv.PairError())
		if len(cmds) == 0 {
			fmt.Println("Nothing to fix: pairing is not blocked by a setting of this machine that dmzd-webbs can change.")
			return
		}
		did, err := webbs.RunFix(cmds, askWatch, runSudo, os.Stdout)
		if err != nil {
			fmt.Println("The fix did not complete:", err)
		}
		if did {
			fmt.Println("Checking again ...")
			srv.Recheck()
		}
	}
	go func() {
		defer close(watched)
		if *fix { // --fix: once the display is out, offer the fix at once (it asks first)
			select {
			case <-ready:
				if srv.PairError() != nil {
					offerFix()
				}
			case <-watchCtx.Done():
				return
			}
		}
		// R-WEB-53, R-WEB-52: the prompt, `status`, the page's doings as lines, the hand-over; the commands pair, fix, release, quit
		home, _ := webbs.SystemHome()
		sess := webbs.NewConsoleSession(webbs.ConsoleEnv{Srv: srv, Home: home, Lines: lines, Ask: askCtx, Out: os.Stdout, OfferFix: offerFix, Quit: cancel,
			Color: webbs.ColorOK(os.Stdout, os.Getenv)})
		sess.Run(watchCtx)
	}()
	saved, err := srv.Run(ctx)
	stopWatch()
	<-watched
	if err != nil {
		return fail(err)
	}
	if p := srv.Pairing(); p != nil {
		act.Redact(p.Code())
	}
	if saved.By != "" {
		fmt.Printf("\nSaved the draft sent by %s (paired): %s\n", saved.By, saved.Path)
	} else {
		fmt.Printf("\nSaved the draft: %s\n", saved.Path)
	}
	return offerInstall(saved.Path, ask, runSudo)
}

// wallAll sends a message to all consoles (R-WEB-59).
func wallAll(msg string) error {
	cmd := exec.Command("wall")
	cmd.Stdin = strings.NewReader(msg + "\n")
	return cmd.Run()
}

// runAttached runs one command attached to the terminal, so that sudo can ask for the password itself and the command can ask its own questions. The caller
// pauses the console reader meanwhile (R-WEB-39).
func runAttached(argv []string) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// stateDir is the regular user's config folder (the certificate and key), mode 0700.
func stateDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "dmz-webbs"), nil
}

// consoleChoices is the listen menu of this box: the interfaces and their IPv4 addresses, read from the kernel.
func consoleChoices() []webbs.Choice {
	nics, _ := webbs.ListNICs("/sys/class/net")
	return webbs.ListChoices("8444", nics, webbs.IPv4Addrs)
}

// R-WEB-9: the console asks for sudo itself; the page never elevates
func offerInstall(path string, ask func(string) (string, bool), runSudo func([]string) error) int {
	act.Event("install-asked", "path", path)
	if !yes(ask, fmt.Sprintf("Install it as %s now? [y/N] ", webbs.Target)) {
		act.Event("install-answered", "answer", "no")
		fmt.Printf("Not installed. Later: sudo dmzd-webbs install %s\n", path)
		return 0
	}
	replace := false
	if _, err := os.Stat(webbs.Target); err == nil {
		replace = yes(ask, fmt.Sprintf("%s exists. Replace it (the old file is kept in %s)? [y/N] ", webbs.Target, webbs.BackupDir))
		act.Event("install-answered", "answer", "yes", "replace", yn(replace))
		if !replace {
			fmt.Println("Not installed.")
			return 0
		}
	} else {
		act.Event("install-answered", "answer", "yes", "replace", "no")
	}
	args := []string{"install", path}
	if replace {
		args = append(args, "--replace")
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	err = runSudo(append([]string{"sudo", "--", self}, args...))
	act.Event("install-run", "path", path, "replace", yn(replace), "exit", strconv.Itoa(exitCode(err))) // the child runs as root and logs nothing: its exit code is recorded here
	if err != nil {
		return fail(fmt.Errorf("sudo install: %w", err))
	}
	act.Step(webbs.StepInstalled, webbs.Target)
	fmt.Println("Installed. The file is in place; the next step takes the machine over.")
	if b, err := os.ReadFile(webbs.Target); err == nil { // R-WEB-71: on the device the console sets them, through sudo, value typed into dmzctl
		if miss, err := webbs.MissingSecretsWith(b, secretExists); err == nil {
			set := webbs.OfferSecrets(miss, ask, runSudo, os.Stdout)
			act.Event("secrets-offered", "missing", strconv.Itoa(len(miss)), "set", strconv.Itoa(len(set)))
		}
	}
	if !reportSecrets() { // R-WEB-37: no takeover (it arms the HE update timer) while the update password file is missing
		return 0
	}
	takeAsk := func(q string) (string, bool) {
		act.Event("takeover-asked")
		a, ok := ask(q)
		v := strings.ToLower(strings.TrimSpace(a))
		act.Event("takeover-answered", "answer", yn(ok && (v == "y" || v == "yes")))
		return a, ok
	}
	takeRun := func(argv []string) error {
		act.Step(webbs.StepTakeoverRun, webbs.Target) // before the run: a lost session must still find the step
		err := runSudo(argv)
		act.Event("takeover-run", "exit", strconv.Itoa(exitCode(err)))
		return err
	}
	if err := webbs.OfferTakeover(takeAsk, takeRun, os.Stdout); err != nil { // R-WEB-33
		return fail(err)
	}
	return 0
}

func yes(ask func(string) (string, bool), prompt string) bool {
	line, _ := ask(prompt)
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
}

// install runs as root: it copies a validated draft to /etc/dmz/gateway.yml.
func install(args []string) int {
	fs := flag.NewFlagSet("dmzd-webbs install", flag.ExitOnError)
	replace := fs.Bool("replace", false, "replace an existing gateway.yml (the old file is kept)")
	if clicomplete.Stop(fs) {
		return 0
	}
	pos := parseInterspersed(fs, args)
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: dmzd-webbs install FILE [--replace]")
		return 2
	}
	if os.Geteuid() != 0 {
		hint := "sudo dmzd-webbs install " + pos[0]
		if *replace {
			hint += " --replace"
		}
		fmt.Fprintln(os.Stderr, "dmzd-webbs install: needs root; run: "+hint)
		return 1
	}
	if err := webbs.Install(pos[0], webbs.Target, webbs.BackupDir, *replace, time.Now()); err != nil {
		return fail(err)
	}
	fmt.Printf("installed %s\n", webbs.Target)
	fmt.Print(webbs.InstallNextSteps())
	reportSecrets()
	return 0
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// exitCode is the exit status of a finished child: 0 for no error, the child's own code, -1 when it could not be run at all.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func fail(err error) int {
	act.Err("webbs", err)
	fmt.Fprintf(os.Stderr, "dmzd-webbs: %v\n", err)
	return 1
}

// reportSecrets names the `dmzctl secret set` command for every secret file the installed configuration needs and lacks (R-WEB-37, Q-WEB-4); it reports
// false while the HE update password is missing, so that the takeover that arms the update timer is not offered.
func reportSecrets() bool {
	b, err := os.ReadFile(webbs.Target)
	if err != nil {
		return true
	}
	miss, err := webbs.MissingSecretsWith(b, secretExists)
	if err != nil {
		return true
	}
	ok := webbs.ReportMissingSecrets(os.Stdout, miss)
	if !ok {
		act.Event("takeover-held", "reason", "he-update-secret-missing")
	}
	return ok
}

var nodeNameBad = regexp.MustCompile(`[^a-z0-9-]+`)

// terraform writes the Terraform plan folder for one or two node files (R-WEB-62, Q-WEB-7): the folder is ~/.dmzd/terraform of the operating user
// unless --dir says otherwise. It writes files only; it runs no terraform and handles no token or secret value.
func terraform(args []string) int {
	fs := flag.NewFlagSet("dmzd-webbs terraform", flag.ExitOnError)
	dir := fs.String("dir", "", "folder to write the plan to (default ~/.dmzd/terraform of the operating user)")
	if clicomplete.Stop(fs) {
		return 0
	}
	pos := parseInterspersed(fs, args)
	if len(pos) < 1 || len(pos) > 2 {
		fmt.Fprintln(os.Stderr, "usage: dmzd-webbs terraform [--dir DIR] FILE [FILE]   (one node file, or two for a pair)")
		return 2
	}
	home, herr := webbs.SystemHome()
	if herr != nil {
		fmt.Printf("no activity log: %v\n", herr)
	} else if a, err := webbs.OpenActivity(home); err != nil {
		fmt.Printf("no activity log: %v\n", err)
	} else {
		act = a
	}
	code := 0
	act.Step(webbs.StepStarted, "")
	defer func() { act.End(code) }()
	target := *dir
	if target == "" {
		if herr != nil {
			code = fail(fmt.Errorf("no folder to write to: %w; give --dir", herr))
			return code
		}
		target = filepath.Join(home, tfplan.DefaultDirName)
	}
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}
	var nodes []tfplan.Node
	for _, f := range pos {
		b, err := os.ReadFile(f)
		if err != nil {
			code = fail(err)
			return code
		}
		if msgs := webbs.Validate(b); len(msgs) > 0 {
			fmt.Fprintf(os.Stderr, "dmzd-webbs: %s does not validate:\n  %s\n", f, strings.Join(msgs, "\n  "))
			code = 1
			return code
		}
		name := strings.TrimSuffix(filepath.Base(f), filepath.Ext(f))
		name = strings.Trim(nodeNameBad.ReplaceAllString(strings.ToLower(name), "-"), "-")
		nodes = append(nodes, tfplan.Node{Name: name, Doc: b})
	}
	res, err := tfplan.Write(tfplan.Options{Dir: target, Nodes: nodes})
	if err != nil {
		code = fail(err)
		return code
	}
	act.Event("terraform-plan-written", "path", res.Dir, "nodes", strconv.Itoa(len(res.Nodes)), "secrets", strconv.Itoa(len(res.Secrets)))
	act.Step(webbs.StepTerraformWritten, res.Dir)
	fmt.Printf("Terraform plan written to %s (%s)\n\nNext, on the node (see %s/README.md):\n  sudo dmzd token create terraform apply   # put the token in terraform.tfvars; webbs never sees it\n  cd %s && terraform init && terraform plan && terraform apply\n", res.Dir, strings.Join(res.Nodes, ", "), res.Dir, res.Dir)
	if len(res.Secrets) > 0 {
		fmt.Println("\nOpen secrets (named in secrets.tf; set the value yourself, never through webbs):")
		for _, s := range res.Secrets {
			fmt.Printf("  %s   (%s)\n    sudo dmzctl secret set %s\n", s.Key, s.Purpose, s.Path)
		}
	}
	return 0
}

// completionScript is the bash completion script of dmzd-webbs (R-CLI-69). The subcommand table is here, next to the dispatch in main; the flags of
// each command come from its own flag definitions (clicomplete.Collect reads them where each command reaches its clicomplete.Stop call). The
// root takes the flags of the serve mode and of --workstation (a first argument, not a subcommand), so --socket is offered there too.
func completionScript() string {
	fs := clicomplete.Collect(
		func() { serve(nil) },
		func() { workstation(nil) },
		func() { showLog(nil) },
		func() { install(nil) },
		func() { terraform(nil) },
	)
	root := clicomplete.Sub("", fs[0])
	seen := map[string]bool{}
	for _, o := range root.Opts {
		seen[o.Names[0]] = true
	}
	for _, o := range clicomplete.FromFlagSet(fs[1]) {
		if !seen[o.Names[0]] {
			root.Opts = append(root.Opts, o)
		}
	}
	root.Opts = append(root.Opts, clicomplete.Opt{Names: []string{"--workstation"}}, clicomplete.Opt{Names: []string{"--version"}})
	install := clicomplete.Sub("install", fs[3])
	install.ArgFile = true
	tf := clicomplete.Sub("terraform", fs[4])
	tf.ArgFile = true
	root.Subs = []*clicomplete.Node{install, tf, {Name: "status"}, clicomplete.Sub("log", fs[2]), {Name: "completion", ArgVals: []string{"bash"}}}
	return clicomplete.Script("dmzd-webbs", root)
}

// parseInterspersed parses flags before and after the positionals (`install FILE --replace`, as the usage line, the activity log and the runbook write
// it): the standard flag package stops at the first positional, which left --replace as a second FILE and refused the command.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			return pos
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// secretExists says whether a secret file exists. As the operating user a root-only secret directory cannot be read: then `sudo -n test -e` answers
// (sudo was just used for the install); without sudo's cached credentials the file counts as missing, as before.
func secretExists(p string) bool {
	_, err := os.Lstat(p)
	if err == nil {
		return true
	}
	if !errors.Is(err, fs.ErrPermission) || os.Geteuid() == 0 {
		return false
	}
	return exec.Command("sudo", "-n", "test", "-e", p).Run() == nil
}
