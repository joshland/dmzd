// SPDX-License-Identifier: GPL-2.0-only

// Package clientcmd is dmz-client, the enrolment helper of a VPN client machine (R-CLI-35, R-ENR-10). The blob, key and import logic is
// internal/enrol; this package owns the files, the prompts and the wg/wg-quick calls.
package clientcmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
)

// Deps are the things a test replaces besides cli.Ctx.
type Deps struct {
	IsRoot bool
	Home   string
	// IsTTY reports that stdin is a terminal (the import confirmation, R-CLI-35).
	IsTTY func() bool
	// Pass runs a command with the terminal's streams, output not captured, and returns its exit status. An error means it could not be
	// started (exec.ErrNotFound for a missing binary).
	Pass func(c *cli.Ctx, argv []string) (int, error)
}

// OSDeps are the real process's.
func OSDeps() *Deps {
	home, _ := os.UserHomeDir()
	return &Deps{
		IsRoot: os.Geteuid() == 0,
		Home:   home,
		IsTTY: func() bool {
			st, err := os.Stdin.Stat()
			return err == nil && st.Mode()&os.ModeCharDevice != 0
		},
		Pass: func(c *cli.Ctx, argv []string) (int, error) {
			cmd := exec.CommandContext(c.Ctx, argv[0], argv[1:]...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, c.Stdout, c.Stderr
			err := cmd.Run()
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode(), nil
			}
			return 0, err
		},
	}
}

// Main runs dmz-client with argv (without the program name).
func Main(c *cli.Ctx, d *Deps, argv []string) int {
	return cli.Execute(c, cli.AddCompletion(Spec(c, d)), argv)
}

// Spec is the command tree of dmz-client (R-CLI-35).
func Spec(c *cli.Ctx, d *Deps) *cli.Spec {
	def := enrol.DefaultClientDir(d.IsRoot, c.Env("XDG_CONFIG_HOME"), d.Home)
	h := &handler{d: d}
	tunnelArg := &cli.Arg{Name: "tunnel", N: cli.Optional}
	return &cli.Spec{
		Name: "dmz-client",
		Desc: "dmz-client: enroll this machine into a dmz firewall's WireGuard VPN.",
		Flags: []*cli.Flag{{Names: []string{"--dir"}, Dest: "dir", Kind: cli.String, Default: def, Metavar: "DIR",
			Help: "state directory (default " + def + ")"}},
		Subs: []*cli.Spec{
			{Name: "init", Help: "create this machine's keypair", Run: h.init,
				Flags: []*cli.Flag{{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "replace an existing key"}}},
			{Name: "request", Help: "create an enrollment request blob", Run: h.request, Flags: []*cli.Flag{
				{Names: []string{"--name"}, Dest: "name", Kind: cli.String, Required: true, Help: "name for this device (lowercase, digits, hyphens)"},
				{Names: []string{"--tunnel"}, Dest: "tunnel", Kind: cli.String, Help: "tunnel to join (ask the admin)"},
				{Names: []string{"--comment"}, Dest: "comment", Kind: cli.String},
				{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Help: "write the blob to FILE instead of stdout"}}},
			{Name: "import", Help: "install the admin's response", Run: h.imp,
				Args: []*cli.Arg{{Name: "file", N: cli.One, Help: "response file, or - for stdin"}},
				Flags: []*cli.Flag{
					{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "skip the fingerprint confirmation"},
					{Names: []string{"--fingerprint"}, Dest: "fingerprint", Kind: cli.String, Help: "expected server fingerprint (verified instead of asking)"}}},
			{Name: "up", Help: "wg-quick up", Run: h.updown("up"), Args: []*cli.Arg{tunnelArg}},
			{Name: "down", Help: "wg-quick down", Run: h.updown("down"), Args: []*cli.Arg{tunnelArg}},
			{Name: "status", Help: "wg show", Run: h.status, Args: []*cli.Arg{tunnelArg}},
			{Name: "watch", Help: "restart a road-warrior handshake that stalls (after an HA failover, Q-HA-7)", Run: h.watch, Args: []*cli.Arg{tunnelArg}, Flags: []*cli.Flag{
				{Names: []string{"--threshold"}, Dest: "threshold", Kind: cli.Int, Default: "25", Metavar: "SECONDS", Help: "handshake age that counts as stalled (default 25)"},
				{Names: []string{"--interval"}, Dest: "interval", Kind: cli.Int, Default: "5", Metavar: "SECONDS", Help: "how often the counters are read (default 5)"},
				{Names: []string{"--cooldown"}, Dest: "cooldown", Kind: cli.Int, Default: "0", Metavar: "SECONDS", Help: "least time between two restarts of one peer (default: the threshold)"}}},
		},
	}
}

type handler struct{ d *Deps }

// ------------------------------------------------------------------ files ---

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readFile is the stripped content, "" when the file cannot be read.
func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ------------------------------------------------------------- wg runner ---

const installHint = "(install wireguard-tools)"

func notFound(cmd string) error { return cli.Errorf("%s: command not found %s", cmd, installHint) }

// wg runs a wg command through the Runner; a missing binary is the R-CLI-35 error.
func wg(c *cli.Ctx, stdin string, argv ...string) (apply.Result, error) {
	ctx := c.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	r := c.Runner.Run(ctx, apply.Cmd{Argv: argv, Stdin: stdin})
	if r.Err != nil {
		return r, notFound(argv[0])
	}
	return r, nil
}

type keyGen struct{ c *cli.Ctx }

func (k keyGen) run(stdin string, argv ...string) (string, error) {
	r, err := wg(k.c, stdin, argv...)
	if err != nil {
		return "", err
	}
	if r.Code != 0 {
		return "", errors.New(strings.TrimSpace(r.Stderr))
	}
	return r.Stdout, nil
}
func (k keyGen) GenKey() (string, error) { return k.run("", "wg", "genkey") }
func (k keyGen) PubKey(p string) (string, error) {
	return k.run(p+"\n", "wg", "pubkey")
}
func (k keyGen) GenPSK() (string, error) { return k.run("", "wg", "genpsk") }

// --------------------------------------------------------------- commands ---

func dirOf(a *cli.Args) string { return a.Str("dir") }

func (h *handler) init(c *cli.Ctx, a *cli.Args) int {
	dir := dirOf(a)
	p := enrol.ClientPaths(dir)
	if _, err := os.Stat(p.Private); err == nil && !a.Bool("force") {
		c.Printf("key already exists in %s (use --force to replace it)\n", dir)
		if pub := readFile(p.Public); pub != "" {
			fp, err := enrol.Fingerprint(pub)
			if err != nil {
				return c.Fail(err)
			}
			c.Printf("public key:  %s\nfingerprint: %s\n", pub, fp)
		}
		return 0
	}
	priv, pub, fp, err := enrol.ClientInit(keyGen{c})
	if err != nil {
		return c.Fail(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return c.Fail(err)
	}
	if err := writeFile(p.Private, []byte(priv+"\n"), 0o600); err != nil {
		return c.Fail(err)
	}
	if err := writeFile(p.Public, []byte(pub+"\n"), 0o644); err != nil {
		return c.Fail(err)
	}
	c.Printf("created %s (0600)\npublic key:  %s\nfingerprint: %s\n", p.Private, pub, fp)
	return 0
}

func (h *handler) request(c *cli.Ctx, a *cli.Args) int {
	dir := dirOf(a)
	p := enrol.ClientPaths(dir)
	req, blob, pending, err := enrol.ClientRequest(dir, readFile(p.Public), a.Str("name"), a.Str("tunnel"), a.Str("comment"), c.Now().Unix())
	if err != nil {
		return c.Fail(err)
	}
	fp, err := enrol.Fingerprint(req.PublicKey)
	if err != nil {
		return c.Fail(err)
	}
	if err := writeFile(p.PendingPath(req.Name), pending, 0o600); err != nil {
		return c.Fail(err)
	}
	if out := a.Str("out"); out != "" {
		if err := writeFile(out, []byte(blob+"\n"), 0o644); err != nil {
			return c.Fail(err)
		}
		fmt.Fprintf(c.Stderr, "request written to %s\n", out)
	} else {
		c.Println(blob)
	}
	fmt.Fprintf(c.Stderr, "\nfingerprint: %s\nSend the blob to the firewall admin and read them the fingerprint.\n", fp)
	return 0
}

func (h *handler) confirm(c *cli.Ctx, msg string) bool {
	if h.d.IsTTY == nil || !h.d.IsTTY() {
		return false
	}
	c.Printf("%s [y/N] ", msg)
	line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

func (h *handler) imp(c *cli.Ctx, a *cli.Args) int {
	dir := dirOf(a)
	p := enrol.ClientPaths(dir)
	var raw []byte
	var err error
	if a.Str("file") == "-" {
		var sb strings.Builder
		_, err = bufio.NewReader(c.Stdin).WriteTo(&sb)
		raw = []byte(sb.String())
	} else {
		raw, err = os.ReadFile(a.Str("file"))
	}
	priv := readFile(p.Private)
	if priv == "" { // R-ENR-10: the key check comes first
		return c.Failf("no key in %s: run `dmz-client init` first", dir)
	}
	if err != nil {
		return c.Fail(err)
	}
	kg := keyGen{c}
	res, err := enrol.ImportResponse(enrol.ImportInput{
		Dir: dir, Blob: string(raw), PrivateKey: priv,
		Pending: func(name string) ([]byte, bool) {
			b, err := os.ReadFile(p.PendingPath(name))
			return b, err == nil
		},
		PubKey: func(private string) (string, error) { return kg.PubKey(private) },
	})
	if err != nil {
		return c.Fail(err)
	}
	r := res.Response
	c.Printf("server fingerprint: %s\n  endpoint:   %s\n  address:    %s\n  routes:     %s\n", r.ServerFingerprint, r.Endpoint, r.Address,
		strings.Join(r.AllowedIPs, ", "))
	if res.Full {
		c.Println("  NOTE: all your traffic will go through the firewall (full routing)")
	}
	if given := a.Str("fingerprint"); given != "" {
		if !enrol.MatchFingerprint(given, r.ServerFingerprint) {
			return c.Failf("fingerprint does not match the one you expected; NOT installing")
		}
	} else if !a.Bool("yes") && !h.confirm(c, "Does the fingerprint match what the admin told you?") {
		return c.Failf("not confirmed; use --yes or --fingerprint FP to proceed non-interactively")
	}
	conf := p.ConfPath(r.Tunnel)
	if err := writeFile(conf, []byte(res.Config), 0o600); err != nil {
		return c.Fail(err)
	}
	if err := os.Remove(p.PendingPath(r.Name)); err != nil {
		return c.Fail(err)
	}
	c.Printf("wrote %s (0600). Bring it up with: dmz-client up %s\n", conf, r.Tunnel)
	return 0
}

func (h *handler) pass(c *cli.Ctx, argv ...string) int {
	code, err := h.d.Pass(c, argv)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return c.Fail(notFound(argv[0]))
		}
		return c.Fail(err)
	}
	return code
}

func confFor(dir, tunnel string) (string, error) {
	p := enrol.ClientPaths(dir)
	if tunnel != "" {
		path := p.ConfPath(tunnel)
		if _, err := os.Stat(path); err != nil {
			return "", cli.Errorf("%s does not exist", path)
		}
		return path, nil
	}
	var names []string
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".conf") {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names)
	if len(names) != 1 {
		for i, n := range names {
			names[i] = strings.TrimSuffix(n, ".conf")
		}
		list := strings.Join(names, ", ")
		if list == "" {
			list = "none configured"
		}
		return "", cli.Errorf("give the tunnel name (%s)", list)
	}
	return p.Dir + "/" + names[0], nil
}

func (h *handler) updown(verb string) func(*cli.Ctx, *cli.Args) int {
	return func(c *cli.Ctx, a *cli.Args) int {
		path, err := confFor(dirOf(a), a.Str("tunnel"))
		if err != nil {
			return c.Fail(err)
		}
		return h.pass(c, "wg-quick", verb, path)
	}
}

func (h *handler) status(c *cli.Ctx, a *cli.Args) int {
	argv := []string{"wg", "show"}
	if t := a.Str("tunnel"); t != "" {
		argv = append(argv, t)
	}
	return h.pass(c, argv...)
}
