// SPDX-License-Identifier: GPL-2.0-only

package mcp

// `dmz-mcp setup` (R-AI-11): one command on the admin's workstation that writes the dmz-mcp config, fetches a plan-scope token from the
// firewall into its token file, and registers dmz-mcp in the AI tools that can run a local stdio server (harness.go). The token never
// goes through an argument, an environment variable, the config or any output: `ssh HOST dmzd token create NAME plan` writes its stdout
// straight into a 0600 file created before the first byte arrives.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/remote"
)

// setupCertFile is the API certificate of the firewall; its pin is the SHA-256 of its DER form (the same value as certpin.FromFile).
const setupCertFile = "/etc/dmz/api.crt"

// setupCAFile is the pair CA certificate of a pair node (R-API-18): public; trusted as ca_file when the firewall has one.
const setupCAFile = "/etc/dmz/ha/api-ca.crt"

// setupAPIPort is the port of the API listener (R-API-8).
const setupAPIPort = 8443

// tokenNameRe is what a token name may hold: it goes into a remote shell command line, so no shell metacharacter (R-AI-11).
var tokenNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// Runner runs an external command. The real one is os/exec; the tests substitute a fake, so no test needs ssh or a harness (R-AI-11).
type Runner interface {
	Run(name string, args []string, stdout, stderr io.Writer) error
}

type osRunner struct{}

func (osRunner) Run(name string, args []string, stdout, stderr io.Writer) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr // no stdin: nothing can prompt
	return cmd.Run()
}

// setupDeps are what setup reaches outside its own files. RunSetup fills them in; the tests substitute them.
type setupDeps struct {
	Home     string
	In       io.Reader
	Runner   Runner
	LookPath func(string) (string, error)
	Exe      string // the absolute path of this binary, registered in the harnesses
	Hostname func() (string, error)
	Probe    func(cfg *Config) (string, error)
}

// RunSetup is `dmz-mcp setup args...`. It returns the exit code: 0 done (or nothing to do), 1 failed or refused, 2 usage.
func RunSetup(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(stderr, "dmz-mcp setup:", err)
		return 1
	}
	return setupMain(args, setupDeps{Home: home, In: os.Stdin, Runner: osRunner{}, LookPath: exec.LookPath, Exe: selfPath(),
		Hostname: os.Hostname, Probe: ProbeStatus}, stdout, stderr)
}

// selfPath is the absolute path of the running binary, with symlinks resolved, so the harnesses start the same file under any launcher.
func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		p, _ = exec.LookPath("dmz-mcp")
	}
	if p == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return p
}

// setupFlags are the parsed options of one setup run.
type setupFlags struct {
	host, url, name, tokenFile, applyTokenFile, captureTokenFile, config, harness string
	apiPort                                                                       int
	allowApply, allowCapture, force, dryRun, list                                 bool
}

func setupMain(args []string, d setupDeps, stdout, stderr io.Writer) int {
	var f setupFlags
	fs := flag.NewFlagSet("dmz-mcp setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.host, "host", "", "the firewall, [user@]host (ssh as root, so the certificate and the token can be read): required")
	fs.StringVar(&f.url, "url", "", "the API URL (default https://HOST:8443)")
	fs.IntVar(&f.apiPort, "api-port", setupAPIPort, "the API port, when --url is not given")
	fs.StringVar(&f.name, "name", "", "the plan token's name on the firewall (default assistant-HOSTNAME)")
	fs.StringVar(&f.tokenFile, "token-file", "~/.config/dmz/plan.token", "where the plan token is written (mode 0600)")
	fs.StringVar(&f.applyTokenFile, "apply-token-file", "~/.config/dmz/apply.token", "where the apply token goes, with --allow-apply (mode 0600)")
	fs.StringVar(&f.captureTokenFile, "capture-token-file", "~/.config/dmz/capture.token", "where the capture token goes, with --allow-capture (mode 0600)")
	fs.StringVar(&f.config, "config", "", "the dmz-mcp config (default $DMZ_MCP_CONFIG or ~/.config/dmz/mcp.json)")
	fs.StringVar(&f.harness, "harness", "auto", "the AI tools to register: a comma list (see --list), or auto for the installed ones")
	fs.BoolVar(&f.allowApply, "allow-apply", false, "also create an apply-scope token and enable the apply tools (the assistant can then change the firewall)")
	fs.BoolVar(&f.allowCapture, "allow-capture", false, "also create a capture-scope token and enable dmz_capture (the assistant can then capture packets on the firewall: other people's traffic)")
	fs.BoolVar(&f.force, "force", false, "replace an existing token file, config or harness entry (a backup of the config is kept)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "print every file and command, write nothing, create no token")
	fs.BoolVar(&f.list, "list", false, "list the supported harnesses and which are detected")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "dmz-mcp setup: "+format+"\n", a...)
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "dmz-mcp setup: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if f.list {
		return setupList(stdout, d)
	}
	if f.host == "" && d.In != nil {
		fmt.Fprint(stderr, "firewall, [user@]host: ")
		line, _ := bufio.NewReader(d.In).ReadString('\n')
		f.host = strings.TrimSpace(line)
	}
	if f.host == "" {
		fmt.Fprintln(stderr, "dmz-mcp setup: --host is required, for example --host root@fw.example")
		return 2
	}
	dest, sshPort, err := remote.ParseHost(f.host)
	if err != nil {
		fmt.Fprintln(stderr, "dmz-mcp setup:", err)
		return 2
	}
	label := dest[strings.LastIndexByte(dest, '@')+1:]
	if f.name == "" {
		h, _ := d.Hostname()
		f.name = "assistant-" + labelOf(h)
	}
	if !tokenNameRe.MatchString(f.name) {
		fmt.Fprintf(stderr, "dmz-mcp setup: --name must be 1 to 63 letters, digits, dots, dashes or underscores, starting with a letter or digit\n")
		return 2
	}
	if f.apiPort < 1 || f.apiPort > 65535 {
		fmt.Fprintln(stderr, "dmz-mcp setup: --api-port must be 1 to 65535")
		return 2
	}
	if f.url == "" {
		f.url = "https://" + net.JoinHostPort(label, strconv.Itoa(f.apiPort))
	}
	if !strings.HasPrefix(f.url, "https://") {
		fmt.Fprintln(stderr, "dmz-mcp setup: --url must start with https://")
		return 2
	}
	cfgFile := f.config
	if cfgFile == "" {
		if cfgFile, err = DefaultConfigPath(); err != nil {
			return fail("%v", err)
		}
	}
	tokenPath, applyPath, capturePath := expandHome(f.tokenFile), expandHome(f.applyTokenFile), expandHome(f.captureTokenFile)
	chosen, err := pickHarnesses(f.harness, d)
	if err != nil {
		fmt.Fprintln(stderr, "dmz-mcp setup:", err)
		return 2
	}
	if d.Exe == "" {
		return fail("cannot find the dmz-mcp executable to register")
	}

	// Everything that would refuse is checked before the firewall is contacted or a byte is written (R-AI-11).
	if !f.force {
		if exists(tokenPath) {
			return fail("%s already exists: refusing to replace the token (rerun with --force; the old token stays valid on the firewall until revoked)", tokenPath)
		}
		if f.allowApply && exists(applyPath) {
			return fail("%s already exists: refusing to replace the apply token (rerun with --force)", applyPath)
		}
	}
	if f.allowCapture && !f.force && exists(capturePath) {
		return fail("%s already exists: refusing to replace the capture token (rerun with --force)", capturePath)
	}
	ssh := sshArgs(sshPort)
	pemBytes, err := capture(d.Runner, "ssh", append(append([]string{}, ssh...), dest, "cat "+setupCertFile)...)
	if err != nil {
		return fail("cannot read %s over ssh (setup needs root on the firewall, as docs/admin/MCP.md shows): %v", setupCertFile, err)
	}
	pin, err := pemPin([]byte(pemBytes))
	if err != nil {
		return fail("%s on the firewall: %v", setupCertFile, err)
	}

	// R-AI-11, R-API-22 (Q-SEC-6): a node of a pair with the pair CA has its CA certificate (public) beside; it is written next to the config as
	// ca_file, so a renewed certificate, the other node and the VIP are trusted with no new pin. Without one (standalone) the pin alone is kept.
	var caPEM []byte
	if out, err := capture(d.Runner, "ssh", append(append([]string{}, ssh...), dest, "cat "+setupCAFile)...); err == nil && strings.TrimSpace(out) != "" {
		if _, err := pemPin([]byte(out)); err != nil {
			return fail("%s on the firewall: %v", setupCAFile, err)
		}
		caPEM = []byte(strings.TrimSpace(out) + "\n")
	}

	newCfg := &Config{URL: f.url, CertSHA256: pin, TokenFile: tildePath(d.Home, tokenPath)}
	caPath := filepath.Join(filepath.Dir(cfgFile), "pair-ca.pem")
	if caPEM != nil {
		newCfg.CAFile = tildePath(d.Home, caPath)
	}
	if f.allowApply {
		newCfg.ApplyTokenFile, newCfg.AllowApply = tildePath(d.Home, applyPath), true
	}
	if f.allowCapture {
		newCfg.CaptureTokenFile, newCfg.AllowCapture = tildePath(d.Home, capturePath), true
	}
	var oldCfg *Config
	cfgExists := exists(cfgFile)
	if cfgExists {
		old, err := LoadConfig(cfgFile)
		if err != nil {
			if !f.force {
				return fail("%v (rerun with --force to replace it; a backup is kept)", err)
			}
		} else {
			oldCfg = old
			newCfg.Prometheus, newCfg.Grafana = old.Prometheus, old.Grafana // a monitoring setup is kept
		}
	}
	changes := configChanges(oldCfg, newCfg, d.Home)
	if cfgExists && oldCfg != nil && len(changes) > 0 && !f.force {
		fmt.Fprintf(stderr, "dmz-mcp setup: %s would change (rerun with --force to replace it; a backup is kept):\n", cfgFile)
		for _, c := range changes {
			fmt.Fprintln(stderr, "  "+c)
		}
		return 1
	}

	e := &setupEnv{home: d.Home, exe: d.Exe, run: d.Runner, lookPath: d.LookPath, dry: f.dryRun, force: f.force, now: time.Now(), out: stdout, errw: stderr}
	sshTarget := append(append([]string{}, ssh...), dest)
	if f.dryRun {
		e.say("dry run: nothing is written and no token is created; the certificate was read (read only) over ssh")
		e.say("firewall %s, API %s, certificate pin %s", label, f.url, pin)
	}

	// 1. the plan token, and the apply token when asked (R-AI-11: created 0600, streamed, never printed).
	if err := e.mintToken(sshTarget, f.name, "plan", tokenPath); err != nil {
		return fail("%v", err)
	}
	if f.allowApply {
		fmt.Fprintln(stderr, "dmz-mcp setup: WARNING: --allow-apply: the assistant will be able to APPLY changes to the firewall after a plan it made; keep the apply token file private")
		if err := e.mintToken(sshTarget, "assistant-apply-"+labelOf(hostnameOr(d)), "apply", applyPath); err != nil {
			return fail("%v", err)
		}
	}

	if f.allowCapture { // R-AI-13, Q-AI-2: the narrow capture scope, only on request
		fmt.Fprintln(stderr, "dmz-mcp setup: WARNING: --allow-capture: the assistant will be able to CAPTURE packet headers on the firewall (other people's traffic: bounded, one at a time, no payload, audited); keep the capture token file private")
		if err := e.mintToken(sshTarget, "assistant-capture-"+labelOf(hostnameOr(d)), "capture", capturePath); err != nil {
			return fail("%v", err)
		}
	}

	// the pair CA's certificate (public material only), before the config that names it
	if caPEM != nil {
		if f.dryRun {
			e.say("would write %s (the pair CA certificate, public) and set ca_file", caPath)
		} else {
			if err := os.MkdirAll(filepath.Dir(caPath), 0o700); err != nil {
				return fail("%v", err)
			}
			if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
				return fail("%v", err)
			}
			e.say("pair CA certificate: written to %s (ca_file)", caPath)
		}
	}

	// 2. the config: validated the way the server loads it, then renamed into place (the old one is backed up first).
	if err := e.writeConfig(cfgFile, newCfg, cfgExists && oldCfg != nil && len(changes) == 0, changes); err != nil {
		return fail("%v", err)
	}

	// 3. the harnesses.
	code := 0
	var next []string
	for _, h := range chosen {
		if h.unsupported != "" {
			fmt.Fprintf(stdout, "%s: not supported because %s\n", h.name, h.unsupported)
			code = 1
			continue
		}
		status, err := h.register(e)
		if err != nil {
			fmt.Fprintf(stderr, "dmz-mcp setup: %s: %v\n", h.name, err)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s: %s\n", h.name, status)
		next = append(next, h.name+": "+h.next)
	}

	// 4. the check: the config loads and the status route answers with the plan token (dry run: skipped).
	if f.dryRun {
		e.say("would check: load %s and call GET /v1/status once", cfgFile)
	} else if c, err := LoadConfig(cfgFile); err != nil {
		fmt.Fprintln(stderr, "dmz-mcp setup: check:", err)
		code = 1
	} else if v, err := d.Probe(c); err != nil {
		fmt.Fprintln(stderr, "dmz-mcp setup: check failed:", err)
		code = 1
	} else {
		fmt.Fprintf(stdout, "check: dmzd answered GET /v1/status (dmzd %s)\n", v)
	}
	for _, n := range next {
		fmt.Fprintln(stdout, "next: "+n)
	}
	return code
}

// setupList prints the harnesses, which are supported and which are detected (R-AI-11).
func setupList(w io.Writer, d setupDeps) int {
	e := &setupEnv{home: d.Home, run: d.Runner, lookPath: d.LookPath}
	for _, h := range harnesses {
		state := "supported"
		if h.unsupported != "" {
			state = "not supported: " + h.unsupported
		}
		det := "not detected"
		if h.unsupported == "" && h.detect != nil && h.detect(e) {
			det = "detected"
		}
		fmt.Fprintf(w, "%-15s %-12s %s\n", h.name, det, state)
	}
	return 0
}

// mintToken asks the firewall for a token of scope and streams its stdout into file (mode 0600, created before the first byte). The secret
// is not held in a variable beyond the check that it looks like a token, is not printed and is not in the arguments (R-AI-11).
func (e *setupEnv) mintToken(sshTarget []string, name, scope, file string) error {
	remoteCmd := "dmzd token create " + name + " " + scope
	args := append(append([]string{}, sshTarget...), remoteCmd)
	if e.dry {
		e.say("would run: ssh %s", shellJoin(sshTarget)+" "+remoteCmd)
		e.say("would write %s (mode 0600): the token the firewall prints", file)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*")
	if err != nil { // CreateTemp makes the file mode 0600
		return err
	}
	name2 := tmp.Name()
	runErr := e.run.Run("ssh", args, tmp, e.errw)
	closeErr := tmp.Close()
	fail := func(err error) error { _ = os.Remove(name2); return err }
	if runErr != nil {
		return fail(fmt.Errorf("ssh %s %s failed (%v); no token file was written", sshTarget[len(sshTarget)-1], remoteCmd, runErr))
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	b, err := os.ReadFile(name2)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(b)), "dmzt_") || strings.ContainsAny(strings.TrimSpace(string(b)), "\n\r ") {
		return fail(errors.New("the firewall did not return a token; no token file was written"))
	}
	if err := os.Rename(name2, file); err != nil {
		return fail(err)
	}
	e.say("token %s: written to %s (mode 0600)", name, file)
	if exists(file) && e.force {
		e.say("the earlier token is still valid on the firewall; revoke it with dmzd token list / revoke when it is no longer wanted")
	}
	return nil
}

// writeConfig writes the config as JSON. A changed config is backed up first. The new file is loaded by LoadConfig before it replaces the old.
func (e *setupEnv) writeConfig(path string, c *Config, unchanged bool, changes []string) error {
	if unchanged {
		e.say("config %s: unchanged", path)
		return nil
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if e.dry {
		e.say("would write %s (mode 0600)", path)
		for _, ch := range changes {
			e.say("  %s", ch)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if exists(path) {
		if err := backupFile(path, e.now); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(name)
		return fmt.Errorf("writing %s: %v", path, firstErr(werr, cerr))
	}
	if _, err := LoadConfig(name); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("the new config is not valid, %s was not changed: %v", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	for _, ch := range changes {
		e.say("  %s", ch)
	}
	e.say("config %s: written (mode 0600)", path)
	return nil
}

// ProbeStatus loads the config's API and calls GET /v1/status once with the plan token: the read-only route, to the firewall only (R-AI-11).
// It returns dmzd's version. The answer is not printed; errors are redacted like every result.
func ProbeStatus(cfg *Config) (string, error) {
	s := New(cfg, io.Discard)
	b, err := s.api(context.Background(), http.MethodGet, "/v1/status", "", nil, false)
	if err != nil {
		return "", errors.New(s.redact(err.Error()))
	}
	var st struct {
		Version string `json:"version"` // GET /v1/status (internal/api/server.go)
	}
	_ = json.Unmarshal(b, &st)
	if st.Version == "" {
		return "?", nil
	}
	return st.Version, nil
}

// pemPin is the pin of a PEM certificate: the SHA-256 of its DER form, lower-case hex (the form cert_sha256 takes, R-AI-2).
func pemPin(b []byte) (string, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("holds no PEM certificate")
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", fmt.Errorf("not a certificate: %v", err)
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// configChanges lists what differs between the old config (nil when there is none) and the new one, with paths compared expanded.
func configChanges(old, nw *Config, home string) []string {
	var out []string
	cmp := func(name, a, b string) {
		if a != b {
			out = append(out, fmt.Sprintf("%s: %s -> %s", name, orNone(a), orNone(b)))
		}
	}
	o := Config{}
	if old != nil {
		o = *old
	}
	cmp("url", o.URL, nw.URL)
	cmp("cert_sha256", o.CertSHA256, nw.CertSHA256)
	cmp("ca_file", expandHome(o.CAFile), expandHome(nw.CAFile))
	cmp("token_file", expandHome(o.TokenFile), expandHome(nw.TokenFile))
	cmp("apply_token_file", expandHome(o.ApplyTokenFile), expandHome(nw.ApplyTokenFile))
	cmp("capture_token_file", expandHome(o.CaptureTokenFile), expandHome(nw.CaptureTokenFile))
	if o.AllowCapture != nw.AllowCapture {
		out = append(out, fmt.Sprintf("allow_capture: %v -> %v", o.AllowCapture, nw.AllowCapture))
	}
	if o.AllowApply != nw.AllowApply {
		out = append(out, fmt.Sprintf("allow_apply: %v -> %v", o.AllowApply, nw.AllowApply))
	}
	cmp("socket", o.Socket, "")
	cmp("host", o.Host, "")
	return out
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// tildePath writes a path under the home directory as ~/..., the form the config keeps.
func tildePath(home, p string) string {
	if home != "" && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

// sshArgs are the options of every ssh setup runs: no tty, no prompt, the host key checked (never trust on first use).
func sshArgs(port string) []string {
	a := []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes"}
	if port != "" {
		a = append(a, "-p", port)
	}
	return a
}

// capture runs a command and returns its stdout. The error carries the first line of its stderr, never a token.
func capture(r Runner, name string, args ...string) (string, error) {
	var out, errb bytes.Buffer
	if err := r.Run(name, args, &out, &errb); err != nil {
		msg := strings.TrimSpace(errb.String())
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg != "" {
			return "", fmt.Errorf("%v: %s", err, msg)
		}
		return "", err
	}
	return out.String(), nil
}

// labelOf turns a host name into a token-name label: lower case, letters, digits and dashes.
func labelOf(h string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(h) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "workstation"
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func hostnameOr(d setupDeps) string {
	if d.Hostname == nil {
		return ""
	}
	h, _ := d.Hostname()
	return h
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// backupFile copies path to path.bak-<time>, mode 0600, before it is replaced (R-AI-11).
func backupFile(path string, now time.Time) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	base := path + ".bak-" + now.Format("20060102-150405")
	for i := 2; exists(base); i++ {
		base = path + ".bak-" + now.Format("20060102-150405") + "-" + strconv.Itoa(i)
	}
	return os.WriteFile(base, b, 0o600)
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// shellJoin quotes arguments for display only (a dry run prints the commands it would run).
func shellJoin(args []string) string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t'\"$`\\") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}

// setupEnv is what a harness writer needs: the home directory, the executable, the runner, and whether this is a dry run.
type setupEnv struct {
	home     string
	exe      string
	run      Runner
	lookPath func(string) (string, error)
	dry      bool
	force    bool
	now      time.Time
	out      io.Writer
	errw     io.Writer
}

func (e *setupEnv) say(format string, a ...any) {
	fmt.Fprintf(e.out, format+"\n", a...)
}

// HarnessNames lists the names --harness takes, auto included (for the shell completion).
func HarnessNames() []string {
	out := []string{"auto"}
	for _, h := range harnesses {
		out = append(out, h.name)
	}
	return out
}

// pickHarnesses resolves --harness: auto is the installed supported ones; an unknown name is an error.
func pickHarnesses(spec string, d setupDeps) ([]*harness, error) {
	e := &setupEnv{home: d.Home, run: d.Runner, lookPath: d.LookPath}
	if spec == "" || spec == "auto" {
		var out []*harness
		for _, h := range harnesses {
			if h.unsupported == "" && h.detect != nil && h.detect(e) {
				out = append(out, h)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no supported AI tool is installed here; name one with --harness (see --list)")
		}
		return out, nil
	}
	var out []*harness
	for _, n := range strings.Split(spec, ",") {
		n = strings.TrimSpace(n)
		h := harnessByName(n)
		if h == nil {
			return nil, fmt.Errorf("unknown harness %q (see dmz-mcp setup --list)", n)
		}
		out = append(out, h)
	}
	return out, nil
}
