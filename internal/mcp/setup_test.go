// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testExe        = "/opt/dmz/bin/dmz-mcp"
	testPlanTok    = "dmzt_PLANSECRET0123456789"
	testApplyTok   = "dmzt_APPLYSECRET0123456789"
	testCaptureTok = "dmzt_CAPTURESECRET0123456789"
)

// testCert is a self-signed certificate in PEM, and its pin (the SHA-256 of the DER form, which setup must compute).
func testCert(t *testing.T) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dmz-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), hex.EncodeToString(sum[:])
}

// fakeRunner records every command (name and arguments, never a secret) and answers it with fn.
type fakeRunner struct {
	calls []string
	fn    func(name string, args []string, stdout, stderr io.Writer) error
}

func (f *fakeRunner) Run(name string, args []string, stdout, stderr io.Writer) error {
	f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	if f.fn == nil {
		return nil
	}
	return f.fn(name, args, stdout, stderr)
}

func (f *fakeRunner) sshCalls() []string {
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "ssh ") {
			out = append(out, c)
		}
	}
	return out
}

// fakeFirewall answers ssh the way the firewall does: the certificate for cat, a token on stdout for `dmzd token create`.
type fakeFirewall struct {
	cert     []byte
	ca       []byte // the pair CA certificate; nil: the firewall has none
	noCert   bool
	plan     string
	apply    string
	capture  string
	noOutput bool
}

func (f *fakeFirewall) run(name string, args []string, stdout, stderr io.Writer) error {
	if name != "ssh" {
		return fmt.Errorf("unexpected command %s", name)
	}
	remote := args[len(args)-1]
	switch {
	case remote == "cat /etc/dmz/api.crt":
		if f.noCert {
			return errors.New("exit status 1")
		}
		_, _ = stdout.Write(f.cert)
	case remote == "cat /etc/dmz/ha/api-ca.crt":
		if f.ca == nil {
			return errors.New("exit status 1")
		}
		_, _ = stdout.Write(f.ca)
	case strings.HasPrefix(remote, "dmzd token create "):
		if f.noOutput {
			return errors.New("exit status 1")
		}
		tok := f.plan
		if strings.HasSuffix(remote, " apply") {
			tok = f.apply
		}
		if strings.HasSuffix(remote, " capture") {
			tok = f.capture
		}
		_, _ = fmt.Fprintln(stdout, tok)
		_, _ = fmt.Fprintln(stderr, "token created; the secret above is shown once")
	default:
		return errors.New("unexpected remote command: " + remote)
	}
	return nil
}

// setupTest is one run's world: a temp HOME, the fake firewall and the runner, and the probe's answer.
type setupTest struct {
	home string
	fw   *fakeFirewall
	run  *fakeRunner
	cert []byte
	pin  string
	// probeErr is what the status check answers with.
	probeErr error
	probed   int
}

func newSetupTest(t *testing.T) *setupTest {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("DMZ_MCP_CONFIG", "")
	cert, pin := testCert(t)
	st := &setupTest{home: home, cert: cert, pin: pin, fw: &fakeFirewall{cert: cert, plan: testPlanTok, apply: testApplyTok, capture: testCaptureTok}}
	st.run = &fakeRunner{fn: st.fw.run}
	return st
}

// deps are the setup's dependencies in this world.
func (st *setupTest) deps() setupDeps {
	return setupDeps{
		Home:     st.home,
		Runner:   st.run,
		LookPath: func(string) (string, error) { return "", errors.New("not installed") },
		Exe:      testExe,
		Hostname: func() (string, error) { return "WS-Test", nil },
		Probe: func(cfg *Config) (string, error) {
			st.probed++
			return "2.0.test", st.probeErr
		},
	}
}

// run runs setup with args and returns the exit code and what it printed.
func (st *setupTest) setup(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := setupMain(args, st.deps(), &out, &errb)
	return code, out.String(), errb.String()
}

// base is the argument list of a plain run: the firewall, the config in the temp home, one harness that needs no detection.
func (st *setupTest) base(extra ...string) []string {
	args := []string{"--host", "root@fw.example", "--config", filepath.Join(st.home, ".config", "dmz", "mcp.json"), "--harness", "gemini"}
	return append(args, extra...)
}

// files maps every file under dir to its content.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	return out
}

func mode(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestSetup_RAI11_Pin(t *testing.T) {
	cert, want := testCert(t)
	cases := []struct {
		name    string
		in      []byte
		want    string
		wantErr bool
	}{
		{name: "certificate", in: cert, want: want},
		{name: "empty", in: nil, wantErr: true},
		{name: "not PEM", in: []byte("hello"), wantErr: true},
		{name: "private key is not a certificate", in: []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := pemPin(c.in)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error %v", err, c.wantErr)
			}
			if got != c.want {
				t.Fatalf("pin = %s, want %s", got, c.want)
			}
		})
	}
}

func TestSetup_RAI11_Config(t *testing.T) {
	st := newSetupTest(t)
	code, out, errs := st.setup(st.base()...)
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	cfgPath := filepath.Join(st.home, ".config", "dmz", "mcp.json")
	if mode(t, cfgPath) != 0o600 {
		t.Fatalf("config mode %o, want 0600", mode(t, cfgPath))
	}
	c, err := LoadConfig(cfgPath) // the same check dmz-mcp makes at start
	if err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
	if c.URL != "https://fw.example:8443" || c.CertSHA256 != st.pin {
		t.Fatalf("url %q pin %q, want https://fw.example:8443 and %s", c.URL, c.CertSHA256, st.pin)
	}
	if c.TokenFile != filepath.Join(st.home, ".config", "dmz", "plan.token") || c.AllowApply || c.ApplyTokenFile != "" {
		t.Fatalf("token_file %q allow_apply %v apply_token_file %q", c.TokenFile, c.AllowApply, c.ApplyTokenFile)
	}
	if st.probed != 1 || !strings.Contains(out, "check: dmzd answered GET /v1/status") {
		t.Fatalf("the status check ran %d times; output %q", st.probed, out)
	}
}

func TestSetup_RAI11_Token(t *testing.T) {
	st := newSetupTest(t)
	code, _, errs := st.setup(st.base("--name", "assistant-laptop")...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	tok := filepath.Join(st.home, ".config", "dmz", "plan.token")
	if mode(t, tok) != 0o600 {
		t.Fatalf("token mode %o, want 0600", mode(t, tok))
	}
	if b, _ := os.ReadFile(tok); string(b) != testPlanTok+"\n" {
		t.Fatalf("token file holds %q", b)
	}
	sshs := st.run.sshCalls()
	last := sshs[len(sshs)-1]
	if !strings.HasSuffix(last, " root@fw.example dmzd token create assistant-laptop plan") {
		t.Fatalf("token command %q", last)
	}
	for _, c := range sshs {
		if strings.Contains(c, testPlanTok) {
			t.Fatalf("the token reached an argument: %q", c)
		}
	}
}

// TestSetup_RAI11_TokenNeverPrinted: the token is in the token file and nowhere else: not on stdout or stderr, not in a command, not in
// the config, the harness files or a backup.
func TestSetup_RAI11_TokenNeverPrinted(t *testing.T) {
	st := newSetupTest(t)
	code, out, errs := st.setup(st.base("--allow-apply")...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, tok := range []string{testPlanTok, testApplyTok} {
		if strings.Contains(out, tok) || strings.Contains(errs, tok) {
			t.Fatalf("token %s printed", tok[:6])
		}
		for _, c := range st.run.calls {
			if strings.Contains(c, tok) {
				t.Fatalf("token in a command: %q", c)
			}
		}
		for p, content := range files(t, st.home) {
			if strings.Contains(content, tok) && !strings.HasSuffix(p, "plan.token") && !strings.HasSuffix(p, "apply.token") {
				t.Fatalf("token in %s", p)
			}
		}
	}
}

func TestSetup_RAI11_ApplyNeedsTheFlag(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantApply  bool
		wantWarned bool
	}{
		{name: "plan only", args: nil},
		{name: "allow-apply", args: []string{"--allow-apply"}, wantApply: true, wantWarned: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := newSetupTest(t)
			code, _, errs := st.setup(st.base(c.args...)...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errs)
			}
			applyTok := filepath.Join(st.home, ".config", "dmz", "apply.token")
			if _, err := os.Stat(applyTok); (err == nil) != c.wantApply {
				t.Fatalf("apply token exists %v, want %v", err == nil, c.wantApply)
			}
			if c.wantApply && mode(t, applyTok) != 0o600 {
				t.Fatalf("apply token mode %o", mode(t, applyTok))
			}
			if strings.Contains(errs, "WARNING") != c.wantWarned {
				t.Fatalf("warning printed %v, want %v", !c.wantWarned, c.wantWarned)
			}
			c2, _ := LoadConfig(filepath.Join(st.home, ".config", "dmz", "mcp.json"))
			if c2.AllowApply != c.wantApply || (c.wantApply && c2.ApplyTokenFile == "") {
				t.Fatalf("allow_apply %v apply_token_file %q", c2.AllowApply, c2.ApplyTokenFile)
			}
		})
	}
}

// TestSetup_RAI11_Refuses: an existing token, config or harness entry is never replaced without --force, and a config that is replaced is
// backed up first.
func TestSetup_RAI11_Refuses(t *testing.T) {
	cases := []struct {
		name     string
		prepare  func(t *testing.T, st *setupTest)
		args     []string
		wantCode int
		wantText string
		backup   bool
	}{
		{name: "token file exists", prepare: func(t *testing.T, st *setupTest) {
			setupWrite(t, filepath.Join(st.home, ".config", "dmz", "plan.token"), "dmzt_OLD\n", 0o600)
		}, wantCode: 1, wantText: "already exists"},
		{name: "config differs", prepare: func(t *testing.T, st *setupTest) {
			setupWrite(t, filepath.Join(st.home, ".config", "dmz", "mcp.json"), `{"url":"https://other:8443","cert_sha256":"`+strings.Repeat("a", 64)+`","token_file":"~/x.token"}`, 0o600)
		}, wantCode: 1, wantText: "url: https://other:8443 -> https://fw.example:8443"},
		{name: "config differs, force", args: []string{"--force"}, prepare: func(t *testing.T, st *setupTest) {
			setupWrite(t, filepath.Join(st.home, ".config", "dmz", "mcp.json"), `{"url":"https://other:8443","cert_sha256":"`+strings.Repeat("a", 64)+`","token_file":"~/x.token"}`, 0o600)
		}, wantCode: 0, backup: true},
		{name: "harness entry differs", prepare: func(t *testing.T, st *setupTest) {
			setupWrite(t, filepath.Join(st.home, ".gemini", "settings.json"), `{"mcpServers":{"dmz":{"command":"/elsewhere/dmz-mcp"}}}`, 0o600)
		}, wantCode: 1, wantText: "already has a dmz entry that differs"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := newSetupTest(t)
			c.prepare(t, st)
			before := files(t, st.home)
			code, _, errs := st.setup(st.base(c.args...)...)
			if code != c.wantCode {
				t.Fatalf("exit %d, want %d: %s", code, c.wantCode, errs)
			}
			if c.wantText != "" && !strings.Contains(errs, c.wantText) {
				t.Fatalf("stderr %q does not say %q", errs, c.wantText)
			}
			if c.wantCode == 1 {
				for p, content := range before {
					if files(t, st.home)[p] != content {
						t.Fatalf("%s changed although the run was refused", p)
					}
				}
			}
			if c.backup {
				matches, _ := filepath.Glob(filepath.Join(st.home, ".config", "dmz", "mcp.json.bak-*"))
				if len(matches) != 1 {
					t.Fatalf("backups %v, want one", matches)
				}
				if mode(t, matches[0]) != 0o600 {
					t.Fatalf("backup mode %o", mode(t, matches[0]))
				}
			}
		})
	}
}

// TestSetup_RAI11_DryRun: nothing is written, no token is asked for, and every command and file is printed.
func TestSetup_RAI11_DryRun(t *testing.T) {
	st := newSetupTest(t)
	code, out, errs := st.setup(st.base("--dry-run", "--allow-apply")...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if n := len(files(t, st.home)); n != 0 {
		t.Fatalf("dry run wrote %d files", n)
	}
	for _, c := range st.run.sshCalls() {
		if strings.Contains(c, "token create") {
			t.Fatalf("dry run asked for a token: %q", c)
		}
	}
	for _, want := range []string{"would run: ssh", "would write", "would run: ssh", "dmzd token create assistant-ws-test plan", "would write"} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry run output lacks %q:\n%s", want, out)
		}
	}
	if st.probed != 0 {
		t.Fatalf("dry run ran the status check")
	}
}

// TestSetup_RAI11_JSONHarnesses: each JSON harness gets the dmz entry, keeps the other keys, makes a backup, and a second write of the
// same entry changes nothing.
func TestSetup_RAI11_JSONHarnesses(t *testing.T) {
	cases := []struct {
		name string
		path string // relative to home
		seed string
		keep string // a key that must survive
	}{
		{name: "gemini", path: ".gemini/settings.json", seed: `{"theme":"dark","mcpServers":{"other":{"command":"x"}}}`, keep: `"theme": "dark"`},
		{name: "opencode", path: ".config/opencode/opencode.json", seed: `{"model":"m","mcp":{"servers":{"other":{"type":"local","command":["y"]}}}}`, keep: `"model": "m"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := newSetupTest(t)
			p := filepath.Join(st.home, c.path)
			setupWrite(t, p, c.seed, 0o640)
			e := &setupEnv{home: st.home, exe: testExe, run: st.run, now: time.Now(), out: io.Discard, errw: io.Discard}
			h := harnessByName(c.name)
			status, err := h.register(e)
			if err != nil || status != "added" {
				t.Fatalf("first register: %q, %v", status, err)
			}
			body, _ := os.ReadFile(p)
			if !strings.Contains(string(body), c.keep) || !strings.Contains(string(body), testExe) {
				t.Fatalf("entry or kept key missing:\n%s", body)
			}
			if mode(t, p) != 0o640 {
				t.Fatalf("mode changed to %o", mode(t, p))
			}
			if baks, _ := filepath.Glob(p + ".bak-*"); len(baks) != 1 {
				t.Fatalf("backups %v, want one", baks)
			}
			status, err = h.register(e)
			if err != nil || status != "unchanged" {
				t.Fatalf("second register: %q, %v", status, err)
			}
			again, _ := os.ReadFile(p)
			if string(again) != string(body) {
				t.Fatalf("second run changed the file")
			}
		})
	}
}

func TestSetup_RAI11_ClaudeDesktopPath(t *testing.T) {
	st := newSetupTest(t)
	e := &setupEnv{home: st.home, exe: testExe, run: st.run, now: time.Now(), out: io.Discard, errw: io.Discard}
	if _, err := harnessByName("claude-desktop").register(e); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(claudeDesktopDir(st.home), "claude_desktop_config.json")
	var doc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("no config at %s: %v", p, err)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.MCPServers["dmz"]; got.Command != testExe || got.Args == nil {
		t.Fatalf("dmz entry %+v: want the absolute path and an args list", got)
	}
}

// TestSetup_RAI11_Codex: `codex mcp add` writes the section, which is detected and left alone the second time.
func TestSetup_RAI11_Codex(t *testing.T) {
	st := newSetupTest(t)
	cfg := filepath.Join(st.home, ".codex", "config.toml")
	setupWrite(t, cfg, "model = \"x\"\n\n[profiles.a]\nname = \"a\"\n", 0o600)
	fake := &fakeRunner{fn: func(name string, args []string, stdout, stderr io.Writer) error {
		if name == "codex" && len(args) >= 3 && args[0] == "mcp" && args[1] == "add" {
			f, _ := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
			defer f.Close()
			_, _ = fmt.Fprintf(f, "\n[mcp_servers.dmz]\ncommand = \"%s\"\nargs = []\n", args[len(args)-1])
		}
		return nil
	}}
	e := &setupEnv{home: st.home, exe: testExe, run: fake, now: time.Now(), out: io.Discard, errw: io.Discard}
	status, err := harnessByName("codex").register(e)
	if err != nil || status != "added" {
		t.Fatalf("first: %q, %v", status, err)
	}
	if len(fake.calls) != 1 || fake.calls[0] != "codex mcp add dmz -- "+testExe {
		t.Fatalf("calls %v", fake.calls)
	}
	if baks, _ := filepath.Glob(cfg + ".bak-*"); len(baks) != 1 {
		t.Fatalf("backups %v", baks)
	}
	status, err = harnessByName("codex").register(e)
	if err != nil || status != "unchanged" || len(fake.calls) != 1 {
		t.Fatalf("second: %q, %v, calls %v", status, err, fake.calls)
	}
}

// TestSetup_RAI11_ClaudeCode: the harness's own command is used; an existing dmz server with this command is left alone.
func TestSetup_RAI11_ClaudeCode(t *testing.T) {
	st := newSetupTest(t)
	registered := false
	fake := &fakeRunner{fn: func(name string, args []string, stdout, stderr io.Writer) error {
		if name != "claude" {
			return errors.New("unexpected " + name)
		}
		switch strings.Join(args, " ") {
		case "mcp get dmz":
			if !registered {
				return errors.New("exit status 1")
			}
			_, _ = fmt.Fprintf(stdout, "dmz:\n  Command: %s\n", testExe)
		case "mcp add -s user dmz -- " + testExe:
			registered = true
		default:
			return errors.New("unexpected args " + strings.Join(args, " "))
		}
		return nil
	}}
	e := &setupEnv{home: st.home, exe: testExe, run: fake, now: time.Now(), out: io.Discard, errw: io.Discard}
	status, err := harnessByName("claude-code").register(e)
	if err != nil || status != "added" {
		t.Fatalf("first: %q, %v", status, err)
	}
	status, err = harnessByName("claude-code").register(e)
	if err != nil || status != "unchanged" {
		t.Fatalf("second: %q, %v", status, err)
	}
	adds := 0
	for _, c := range fake.calls {
		if strings.HasPrefix(c, "claude mcp add") {
			adds++
		}
	}
	if adds != 1 {
		t.Fatalf("claude mcp add ran %d times, want 1", adds)
	}
}

// TestSetup_RAI11_OpenCodeRefusesJSONC: a file with comments is not rewritten, because a rewrite would drop them.
func TestSetup_RAI11_OpenCodeRefusesJSONC(t *testing.T) {
	st := newSetupTest(t)
	p := filepath.Join(st.home, ".config", "opencode", "opencode.json")
	seed := "{\n  // my servers\n  \"mcp\": {}\n}\n"
	setupWrite(t, p, seed, 0o600)
	e := &setupEnv{home: st.home, exe: testExe, run: st.run, now: time.Now(), out: io.Discard, errw: io.Discard}
	if _, err := harnessByName("opencode").register(e); err == nil || !strings.Contains(err.Error(), "not plain JSON") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if b, _ := os.ReadFile(p); string(b) != seed {
		t.Fatalf("file changed")
	}
}

func TestSetup_RAI11_UnsupportedAndList(t *testing.T) {
	st := newSetupTest(t)
	code, out, _ := st.setup(st.base("--harness", "chatgpt")...)
	if code != 1 || !strings.Contains(out, "chatgpt: not supported because") {
		t.Fatalf("exit %d, output %q", code, out)
	}
	st2 := newSetupTest(t)
	code, out, _ = st2.setup("--list")
	if code != 0 {
		t.Fatalf("list exit %d", code)
	}
	for _, h := range harnesses {
		if !strings.Contains(out, h.name) {
			t.Fatalf("list lacks %s", h.name)
		}
	}
	if n := len(files(t, st2.home)); n != 0 {
		t.Fatalf("list wrote %d files", n)
	}
}

func TestSetup_RAI11_TokenNameRefused(t *testing.T) {
	cases := []string{"a;rm -rf /", "-x", "a b", "$(id)", strings.Repeat("a", 64)}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			st := newSetupTest(t)
			code, _, _ := st.setup(st.base("--name", name)...)
			if code != 2 || len(st.run.sshCalls()) != 0 {
				t.Fatalf("exit %d, ssh calls %v", code, st.run.calls)
			}
		})
	}
}

func TestSetup_RAI11_FailuresWriteNoToken(t *testing.T) {
	cases := []struct {
		name  string
		fw    func(*fakeFirewall)
		text  string
		code  int
		token bool
	}{
		{name: "certificate unreadable", fw: func(f *fakeFirewall) { f.noCert = true }, text: "cannot read /etc/dmz/api.crt", code: 1},
		{name: "token command fails", fw: func(f *fakeFirewall) { f.noOutput = true }, text: "no token file was written", code: 1},
		{name: "firewall answers without a token", fw: func(f *fakeFirewall) { f.plan = "not a token" }, text: "did not return a token", code: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := newSetupTest(t)
			c.fw(st.fw)
			code, _, errs := st.setup(st.base()...)
			if code != c.code || !strings.Contains(errs, c.text) {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			if _, err := os.Stat(filepath.Join(st.home, ".config", "dmz", "plan.token")); err == nil {
				t.Fatalf("a token file was written")
			}
			if left, _ := filepath.Glob(filepath.Join(st.home, ".config", "dmz", ".plan.token.*")); len(left) != 0 {
				t.Fatalf("a temporary token file was left: %v", left)
			}
		})
	}
}

func TestSetup_RAI11_StatusCheckFailureIsReported(t *testing.T) {
	st := newSetupTest(t)
	st.probeErr = errors.New("cannot reach dmzd")
	code, _, errs := st.setup(st.base()...)
	if code != 1 || !strings.Contains(errs, "check failed") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func TestSetup_RAI11_HostRequired(t *testing.T) {
	st := newSetupTest(t)
	code, _, errs := st.setup("--harness", "gemini")
	if code != 2 || !strings.Contains(errs, "--host is required") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func setupWrite(t *testing.T, p, content string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// TestSetup_RAI11_Probe: the final check loads the written config and reads GET /v1/status with the plan token; a wrong token or pin is
// an error that carries no token.
func TestSetup_RAI11_Probe(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, _ := tokenFiles(t, dir)
	fake := &fakeDmzd{}
	url, pin := tlsAPI(t, fake)
	cases := []struct {
		name    string
		cfg     *Config
		wantErr bool
	}{
		{name: "pinned and token", cfg: &Config{URL: url, CertSHA256: pin, TokenFile: planF}},
		{name: "wrong pin", cfg: &Config{URL: url, CertSHA256: strings.Repeat("0", 64), TokenFile: planF}, wantErr: true},
		{name: "wrong token", cfg: &Config{URL: url, CertSHA256: pin, TokenFile: writeFile(t, dir, "wrong.token", "dmzt_WRONGVALUE\n", 0o600)}, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := ProbeStatus(c.cfg)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error %v", err, c.wantErr)
			}
			if err != nil && (strings.Contains(err.Error(), planTok) || strings.Contains(err.Error(), "dmzt_")) {
				t.Fatalf("the error carries a token: %v", err)
			}
			if err == nil && v != "9.9.9" {
				t.Fatalf("version %q", v)
			}
		})
	}
}
