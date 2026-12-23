// SPDX-License-Identifier: GPL-2.0-only

package secret

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// run executes `dmzctl secret ARGS...` with the given stdin and config (DMZ_CONFIG) and returns the exit code and streams.
func run(t *testing.T, stdin *os.File, cfg string, args ...string) (int, string, string) {
	t.Helper()
	var out bytes.Buffer
	code, errs := runWith(t, stdin, &out, cfg, args...)
	return code, out.String(), errs
}

// runWith is run with a caller-chosen stdout (a *os.File for the terminal check).
func runWith(t *testing.T, stdin *os.File, stdout io.Writer, cfg string, args ...string) (int, string) {
	t.Helper()
	var errb bytes.Buffer
	vars := map[string]string{"DMZ_CONFIG": cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: stdout, Stderr: &errb, Stdin: stdin, Env: func(k string) string { return vars[k] }}
	if stdin == nil {
		c.Stdin = strings.NewReader("")
	}
	code := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"secret"}, args...))
	return code, errb.String()
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// R-AI-4: generate writes a new 0600 file in the requested format and prints only the path, the mode and the count.
func TestGenerate_RAI4(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		bytes int
		check func(t *testing.T, content string)
	}{
		{"hex default", nil, 32, func(t *testing.T, s string) {
			if _, err := hex.DecodeString(s); err != nil || len(s) != 64 {
				t.Fatalf("not 32 bytes of hex: %q", s)
			}
		}},
		{"hex 4 bytes", []string{"--kind", "hex", "--bytes", "4"}, 4, func(t *testing.T, s string) {
			if _, err := hex.DecodeString(s); err != nil || len(s) != 8 {
				t.Fatalf("not 4 bytes of hex: %q", s)
			}
		}},
		{"token", []string{"--kind", "token", "--bytes", "24"}, 24, func(t *testing.T, s string) {
			b, err := base64.RawURLEncoding.DecodeString(s)
			if err != nil || len(b) != 24 || strings.ContainsAny(s, "+/=") {
				t.Fatalf("not URL-safe base64 of 24 bytes: %q", s)
			}
		}},
		{"wg", []string{"--kind", "wg"}, 32, func(t *testing.T, s string) {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil || len(b) != 32 {
				t.Fatalf("not a 32-byte base64 key: %q", s)
			}
			if b[0]&7 != 0 || b[31]&128 != 0 || b[31]&64 == 0 {
				t.Fatalf("key is not clamped: %x", b)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "s.key")
			code, out, errs := run(t, nil, "", append([]string{"generate", p}, tc.args...)...)
			if code != 0 || errs != "" {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			if want := "created " + p + " (0600, " + itoa(tc.bytes) + " bytes)\n"; out != want {
				t.Fatalf("stdout %q, want %q", out, want)
			}
			if mode(t, p) != 0o600 {
				t.Fatalf("mode %o", mode(t, p))
			}
			b, _ := os.ReadFile(p)
			tc.check(t, strings.TrimSuffix(string(b), "\n"))
			if strings.Contains(out, strings.TrimSuffix(string(b), "\n")) {
				t.Fatal("the content was printed")
			}
		})
	}
}

// R-AI-4: generate refuses an existing file (also a symlink, which it never follows) unless --force; the parent is 0700 when created.
func TestGenerate_RAI4_Exists(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s.key")
	os.WriteFile(p, []byte("keep-me\n"), 0o600)
	code, out, errs := run(t, nil, "", "generate", p)
	if code != 1 || !strings.Contains(errs, "exists") || out != "" {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
	if b, _ := os.ReadFile(p); string(b) != "keep-me\n" {
		t.Fatal("existing file changed")
	}
	if code, _, errs := run(t, nil, "", "generate", p, "--force"); code != 0 {
		t.Fatalf("--force: exit %d %q", code, errs)
	}
	if b, _ := os.ReadFile(p); string(b) == "keep-me\n" || mode(t, p) != 0o600 {
		t.Fatal("--force did not replace the file with a 0600 one")
	}

	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("target\n"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)
	if code, _, _ := run(t, nil, "", "generate", link); code != 1 {
		t.Fatalf("symlink: exit %d, want 1", code)
	}
	if b, _ := os.ReadFile(target); string(b) != "target\n" {
		t.Fatal("symlink target was written")
	}

	nested := filepath.Join(dir, "new", "dir", "k")
	if code, _, errs := run(t, nil, "", "generate", nested); code != 0 {
		t.Fatalf("nested: exit %d %q", code, errs)
	}
	fi, _ := os.Stat(filepath.Dir(nested))
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("created parent mode %o, want 0700", fi.Mode().Perm())
	}
}

// R-AI-4: generate refuses a bad kind or size, and --bytes with wg.
func TestGenerate_RAI4_Refuses(t *testing.T) {
	cases := map[string][]string{
		"bytes 0":      {"--bytes", "0"},
		"bytes big":    {"--bytes", "5000"},
		"wg bytes":     {"--kind", "wg", "--bytes", "16"},
		"unknown kind": {"--kind", "password"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "k")
			if code, _, _ := run(t, nil, "", append([]string{"generate", p}, extra...)...); code == 0 {
				t.Fatal("accepted")
			}
			if _, err := os.Stat(p); err == nil {
				t.Fatal("file written despite refusal")
			}
		})
	}
}

// R-AI-4: set refuses unless stdin and stdout are terminals; a pipe on stdin is refused and nothing is written.
func TestSet_RAI4_RefusesPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	w.WriteString("supersecret\nsupersecret\n")
	p := filepath.Join(t.TempDir(), "s")
	code, out, errs := run(t, r, "", "set", p)
	if code != 1 || !strings.Contains(errs, "terminal") || !strings.Contains(errs, "! dmzctl secret set") {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	if out != "" || strings.Contains(errs, "supersecret") {
		t.Fatal("value leaked into output")
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("file written from a pipe")
	}
}

// R-AI-4: set with a terminal (faked) reads twice without echo, refuses a mismatch and an empty value, writes 0600 and
// prints only path, mode and size.
func TestSet_RAI4_Terminal(t *testing.T) {
	oldTerm, oldRead := IsTerminal, ReadHidden
	t.Cleanup(func() { IsTerminal, ReadHidden = oldTerm, oldRead })
	IsTerminal = func(*os.File) bool { return true }
	cases := []struct {
		name    string
		values  []string
		wantOK  bool
		wantErr string
	}{
		{"same twice", []string{"s3cret-value", "s3cret-value"}, true, ""},
		{"mismatch", []string{"s3cret-value", "other"}, false, "differ"},
		{"empty", []string{"", ""}, false, "empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := 0
			ReadHidden = func(*os.File) (string, error) { v := tc.values[i%2]; i++; return v, nil }
			r, w, _ := os.Pipe()
			defer r.Close()
			defer w.Close()
			so, _ := os.Create(filepath.Join(t.TempDir(), "stdout"))
			defer so.Close()
			p := filepath.Join(t.TempDir(), "s")
			code, errs := runWith(t, r, so, "", "set", p)
			ob, _ := os.ReadFile(so.Name())
			out := string(ob)
			if tc.wantOK {
				if code != 0 || !strings.HasSuffix(out, "set "+p+" (0600, 12 bytes)\n") {
					t.Fatalf("exit %d out %q err %q", code, out, errs)
				}
				if mode(t, p) != 0o600 {
					t.Fatalf("mode %o", mode(t, p))
				}
				if b, _ := os.ReadFile(p); string(b) != "s3cret-value\n" {
					t.Fatal("wrong content")
				}
			} else {
				if code != 1 || !strings.Contains(errs, tc.wantErr) {
					t.Fatalf("exit %d err %q", code, errs)
				}
				if _, err := os.Stat(p); err == nil {
					t.Fatal("file written")
				}
			}
			if strings.Contains(out+errs, "s3cret") || strings.Contains(out+errs, "other") {
				t.Fatal("value printed")
			}
		})
	}
}

// R-AI-4: check reports missing, ok, bad-mode, empty; exits 1 for anything not ok; prints no content.
func TestCheck_RAI4_Statuses(t *testing.T) {
	dir := t.TempDir()
	okF := filepath.Join(dir, "ok.secret")
	os.WriteFile(okF, []byte("CONTENT-MARKER-123\n"), 0o600)
	wide := filepath.Join(dir, "wide.secret")
	os.WriteFile(wide, []byte("wide\n"), 0o644)
	os.Chmod(wide, 0o644)
	empty := filepath.Join(dir, "empty.secret")
	os.WriteFile(empty, nil, 0o600)
	missing := filepath.Join(dir, "missing.secret")
	cfg := filepath.Join(dir, "gateway.yml")
	yml := "schema_version: 2\nha:\n  enabled: true\n  auth_pass_file: " + okF + "\n  sync_key_file: " + missing + "\n" +
		"  peer: 10.0.0.2\nadmin:\n  peer:\n    api_token_file: " + wide + "\n" +
		"routing:\n  ospf:\n    areas:\n      - id: 0\n        interfaces:\n          - name: lan0\n            auth: {type: md5, key_id: 1, key_file: " + empty + "}\n"
	os.WriteFile(cfg, []byte(yml), 0o600)

	code, out, errs := run(t, nil, cfg, "check")
	if code != 1 || errs != "" {
		t.Fatalf("exit %d err %q", code, errs)
	}
	for _, want := range []string{"OK", "MISSING", "BAD-MODE", "EMPTY", "ha.auth_pass_file", "ha.sync_key_file", "admin.peer.api_token_file", "routing.ospf.areas[0].interfaces[0].auth.key_file", "0644", "0600"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CONTENT-MARKER") {
		t.Fatal("content printed")
	}
	if len(strings.Split(strings.TrimSpace(out), "\n")) != 4 {
		t.Fatalf("want one line per reference:\n%s", out)
	}

	// all ok: exit 0; a config that names no secret: exit 0
	os.WriteFile(filepath.Join(dir, "ok2.yml"), []byte("ha:\n  auth_pass_file: "+okF+"\n"), 0o600)
	if code, _, _ := run(t, nil, filepath.Join(dir, "ok2.yml"), "check"); code != 0 {
		t.Fatalf("all ok: exit %d", code)
	}
	os.WriteFile(filepath.Join(dir, "none.yml"), []byte("lan: {}\n"), 0o600)
	if code, out, _ := run(t, nil, filepath.Join(dir, "none.yml"), "check"); code != 0 || !strings.Contains(out, "no secret files") {
		t.Fatalf("none: exit %d %q", code, out)
	}
}

// R-AI-4: check --json prints the same facts as an array, and no content.
func TestCheck_RAI4_JSON(t *testing.T) {
	dir := t.TempDir()
	okF := filepath.Join(dir, "ok")
	os.WriteFile(okF, []byte("JSON-MARKER\n"), 0o600)
	cfg := filepath.Join(dir, "g.yml")
	os.WriteFile(cfg, []byte("ha:\n  auth_pass_file: "+okF+"\n"), 0o600)
	code, out, _ := run(t, nil, cfg, "check", "--json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(out, "JSON-MARKER") {
		t.Fatal("content printed")
	}
	var rows []Row
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(rows) != 1 || rows[0].Status != "ok" || rows[0].Key != "ha.auth_pass_file" || rows[0].Mode != "0600" || rows[0].Size != 12 {
		t.Fatalf("rows = %+v", rows)
	}
}

// R-AI-4: check does not follow a symlink, and reports it.
func TestCheck_RAI4_Symlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("LINK-MARKER\n"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)
	cfg := filepath.Join(dir, "g.yml")
	os.WriteFile(cfg, []byte("ha:\n  auth_pass_file: "+link+"\n"), 0o600)
	code, out, _ := run(t, nil, cfg, "check")
	if code != 1 || !strings.Contains(out, "SYMLINK") || strings.Contains(out, "LINK-MARKER") {
		t.Fatalf("exit %d out %q", code, out)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// R-AI-4: set refuses to replace an existing secret without --force, and leaves it as it was.
func TestSet_RAI4_ExistingNeedsForce(t *testing.T) {
	oldTerm, oldRead := IsTerminal, ReadHidden
	t.Cleanup(func() { IsTerminal, ReadHidden = oldTerm, oldRead })
	IsTerminal = func(*os.File) bool { return true }
	ReadHidden = func(*os.File) (string, error) { return "new-value", nil }
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, []byte("old-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	so, _ := os.Create(filepath.Join(t.TempDir(), "stdout"))
	defer so.Close()
	code, errs := runWith(t, r, so, "", "set", p)
	if b, _ := os.ReadFile(p); code != 1 || !strings.Contains(errs, "exists") || string(b) != "old-value\n" {
		t.Fatalf("exit %d err %q content %q", code, errs, b)
	}
	if code, errs := runWith(t, r, so, "", "set", "--force", p); code != 0 {
		t.Fatalf("--force: exit %d err %q", code, errs)
	}
	if b, _ := os.ReadFile(p); string(b) != "new-value\n" {
		t.Fatalf("content %q", b)
	}
}

// report-176: the pair's VRRP password (vrrp.secret) is generated at 8 characters, keepalived's limit; a --bytes that makes it longer is refused
// and nothing is written (field, 2026-12-22: the default 64 characters failed the takeover).
func TestGenerate_Report176_VRRPSecretFitsThePassLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		wantLen int
		wantErr string
	}{
		{"default", nil, 8, ""},
		{"token", []string{"--kind", "token"}, 8, ""},
		{"too long", []string{"--bytes", "32"}, 0, "at most 8 characters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "ha", "vrrp.secret")
			code, _, errs := run(t, nil, "", append([]string{"generate", p}, tc.args...)...)
			if tc.wantErr != "" {
				if code == 0 || !strings.Contains(errs, tc.wantErr) {
					t.Fatalf("exit %d, stderr %q", code, errs)
				}
				if _, err := os.Stat(p); err == nil {
					t.Error("written although refused")
				}
				return
			}
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			b, _ := os.ReadFile(p)
			if got := len(strings.TrimSuffix(string(b), "\n")); got != tc.wantLen {
				t.Errorf("%d characters, want %d", got, tc.wantLen)
			}
		})
	}
}
