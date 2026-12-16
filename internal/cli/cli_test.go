// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func testCtx() (*Ctx, *bytes.Buffer, *bytes.Buffer, *apply.FakeRunner) {
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	run := &apply.FakeRunner{}
	env := map[string]string{}
	c := &Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Env: func(k string) string { return env[k] }, Runner: run,
		Now: func() time.Time { return time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC) }, Ctx: context.Background()}
	return c, out, errb, run
}

func sampleRoot() *Spec {
	return &Spec{Name: "dmzctl", Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String}}, Subs: []*Spec{
		{Name: "vpn", Subs: []*Spec{{Name: "add", Flags: []*Flag{
			{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: Bool},
			{Names: []string{"--delete"}, Dest: "delete", Kind: Bool},
			{Names: []string{"--port"}, Dest: "port", Kind: Int},
			{Names: []string{"--mode"}, Dest: "mode", Kind: String, Choices: []string{"a", "b"}},
			{Names: []string{"--tag"}, Dest: "tag", Kind: Append},
			{Names: []string{"--need"}, Dest: "need", Kind: String, Required: true},
		}, Args: []*Arg{{Name: "name", N: One}, {Name: "more", N: Star}},
			Run: func(c *Ctx, a *Args) int {
				c.Printf("name=%s more=%v port=%d mode=%s tags=%v dry=%v need=%s cfg=%s\n", a.Str("name"), a.List("more"), a.Int("port"), a.Str("mode"), a.List("tag"), a.Bool("dry-run"), a.Str("need"), a.Str("config"))
				return 0
			}}}},
		{Name: "go", Run: func(c *Ctx, a *Args) int { return 7 }},
	}}
}

// TestParse_RCLI4: unique prefixes, --opt=value, options after positionals, choices, ints, required options, exit 2 with the argparse message.
func TestParse_RCLI4(t *testing.T) {
	tests := []struct {
		argv []string
		code int
		out  string // substring of stdout
		err  string // substring of stderr
	}{
		{[]string{"-c", "x.yml", "vpn", "add", "n1", "--need", "N", "--dry", "--port=5", "--tag", "a", "--tag=b"}, 0, "name=n1 more=[] port=5 mode= tags=[a b] dry=true need=N cfg=x.yml", ""},
		{[]string{"vpn", "add", "--need", "N", "n1", "x", "y"}, 0, "name=n1 more=[x y]", ""},
		{[]string{"vpn", "add", "--ne", "N", "n1"}, 0, "need=N", ""},
		{[]string{"vpn", "add", "--d", "--need", "N", "n1"}, 2, "", "ambiguous option: --d could match --delete, --dry-run"},
		{[]string{"vpn", "add", "--need", "N", "--port", "x", "n1"}, 2, "", "dmzctl vpn add: error: argument --port: invalid int value: 'x'"},
		{[]string{"vpn", "add", "--need", "N", "--mode", "z", "n1"}, 2, "", "argument --mode: invalid choice: 'z' (choose from 'a', 'b')"},
		{[]string{"vpn", "add", "n1"}, 2, "", "dmzctl vpn add: error: the following arguments are required: --need"},
		{[]string{"vpn", "add", "--need", "N"}, 2, "", "the following arguments are required: name"},
		{[]string{"vpn", "add", "--need", "N", "--bogus", "n1"}, 2, "", `dmzctl vpn add: unknown option "--bogus".`},
		{[]string{"nope"}, 2, "", `dmzctl: unknown command "nope".`},
		{[]string{"go"}, 7, "", ""},
		{[]string{"vpn"}, 2, "usage: dmzctl vpn", ""}, // a group without a subcommand prints its help on stdout, exit 2
		{[]string{"-h"}, 0, "usage: dmzctl", ""},      // help exits 0
		{[]string{"vpn", "add", "--he"}, 0, "usage: dmzctl vpn add", ""},
	}
	for _, tc := range tests {
		c, out, errb, _ := testCtx()
		code := Execute(c, sampleRoot(), tc.argv)
		if code != tc.code || !strings.Contains(out.String(), tc.out) || !strings.Contains(errb.String(), tc.err) {
			t.Errorf("%v: code %d (want %d)\nstdout: %q\nstderr: %q", tc.argv, code, tc.code, out.String(), errb.String())
		}
	}
}

func TestFormats_RCLI5(t *testing.T) {
	if got := Safe("a\x00b\u00a0c\u2028d\n"); got != `a\x00b\xa0c\u2028d\x0a` {
		t.Errorf("Safe = %q", got)
	}
	for in, want := range map[int64]string{0: "0B", 1023: "1023B", 1024: "1.0K", 1536: "1.5K", 3 << 20: "3.0M", 5 << 40: "5.0T", 2048 << 40: "2048.0T"} {
		if got := HumanBytes(in); got != want {
			t.Errorf("HumanBytes(%d) = %s, want %s", in, got, want)
		}
	}
	for in, want := range map[int64]string{5: "5s", 59: "59s", 60: "1m00s", 3599: "59m59s", 3600: "1h00m", 86399: "23h59m", 86400: "1d00h", 90061: "1d01h"} {
		if got := HumanAge(in); got != want {
			t.Errorf("HumanAge(%d) = %s, want %s", in, got, want)
		}
	}
	if n, err := ParseSince("2d"); err != nil || n != 172800 {
		t.Errorf("ParseSince: %d %v", n, err)
	}
	if _, err := ParseSince("x"); err == nil || err.Error() != "bad duration 'x' (use e.g. 90s, 15m, 1h, 2d)" {
		t.Errorf("ParseSince(x): %v", err)
	}
	got := Table([][]string{{"NAME", "N"}, {"a", "1"}, {"longer", "\x01"}})
	if got != "NAME    N\na       1\nlonger  \\x01\n" {
		t.Errorf("Table = %q", got)
	}
}

func TestExec_RCLI5(t *testing.T) {
	c, _, _, run := testCtx()
	run.On(`^missing`, apply.Result{Err: os.ErrNotExist, Code: 127})
	if _, err := c.Exec(0, "missing", "x"); err == nil || err.Error() != "missing: command not found (is the package installed?)" {
		t.Errorf("not found: %v", err)
	}
	run.On(`^nofork`, apply.Result{Err: syscall.EAGAIN, Code: 127})
	if _, err := c.Exec(0, "nofork"); err == nil || !strings.Contains(err.Error(), "nofork: could not start:") || strings.Contains(err.Error(), "command not found") {
		t.Errorf("a start failure is not a missing package: %v", err) // report the real cause (2026-12-04: a node's diag said every tool was not found)
	}
	run.On(`^bad`, apply.Result{Code: 2, Stderr: "boom\n"})
	if _, err := c.Exec(0, "bad"); err == nil || err.Error() != "bad: boom" {
		t.Errorf("exit: %v", err)
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func example(t *testing.T, name string) string {
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return writeTemp(t, string(b))
}

// TestValidate_RCLI15 covers valid, invalid, unreadable, the zone matrix and the warnings.
func TestValidate_RCLI15(t *testing.T) {
	c, out, errb, _ := testCtx()
	p := example(t, "gateway-multi-lan.yml")
	if code := Execute(c, Root("dmzctl"), []string{"validate", p}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	s := out.String()
	if !strings.HasPrefix(s, p+": OK\nzone matrix (who may start connections to whom; firewall.zones, default firewall.between_zones: deny):\n  ") ||
		!strings.Contains(s, " -> ") {
		t.Errorf("output:\n%s", s)
	}
	c, out, errb, _ = testCtx()
	bad := writeTemp(t, "hostname: X\n")
	if code := Execute(c, Root("dmzctl"), []string{"validate", bad}); code != 1 || out.Len() != 0 ||
		!strings.HasPrefix(errb.String(), bad+": 3 problem(s):\n  - hostname: required, lowercase letters/digits/hyphens\n") {
		t.Errorf("invalid: code %d\n%s", code, errb)
	}
	c, _, errb, _ = testCtx()
	if code := Execute(c, Root("dmzctl"), []string{"validate", "/nonexistent/x.yml"}); code != 1 || !strings.HasPrefix(errb.String(), "dmzctl: cannot read /nonexistent/x.yml: No such file or directory") {
		t.Errorf("unreadable: %d %s", code, errb)
	}
	c, out, _, _ = testCtx()
	Execute(c, Root("dmzctl"), []string{"validate", example(t, "gateway-ha-vpn.yml")})
	if !strings.Contains(out.String(), "warning: ha: the HA link ") {
		t.Errorf("warnings:\n%s", out)
	}
}

func TestEditPipeline_RCLI6(t *testing.T) {
	src := example(t, "gateway-standalone.yml")
	mut := func(add bool) Mutation {
		return func(cfg *config.Map) (string, error) {
			if add {
				mon, _ := cfg.Get("monitor")
				if m, ok := mon.(*config.Map); ok {
					m.Set("detail", true)
				} else {
					nm := config.NewMap()
					nm.Set("detail", true)
					cfg.Set("monitor", nm)
				}
			}
			return "monitoring detail on", nil
		}
	}
	run := func(m Mutation, argv ...string) (int, string, string) {
		c, out, errb, _ := testCtx()
		spec := &Spec{Name: "dmzctl", Flags: append(EditFlags(), &Flag{Names: []string{"-c"}, Dest: "config", Kind: String}),
			Run: func(c *Ctx, a *Args) int { return Edit(c, a, m) }}
		return Execute(c, spec, append([]string{"-c", src}, argv...)), out.String(), errb.String()
	}
	if code, out, _ := run(mut(false), "--no-apply"); code != 0 || out != "no change\n" && !strings.Contains(out, "monitoring") {
		// the first dump rewrites the file with the header, so "no change" only holds for an already managed file
		t.Logf("first run: %d %q", code, out)
	}
	// dry run: a unified diff, nothing written
	cur, _ := os.ReadFile(src)
	code, out, errb := run(mut(true), "--dry-run")
	if code != 0 || !strings.HasPrefix(out, "--- current\n+++ proposed\n@@ ") || !strings.Contains(out, "+  detail: true") {
		t.Errorf("dry run: %d\n%s%s", code, out, errb)
	}
	if after, _ := os.ReadFile(src); string(after) != string(cur) {
		t.Error("--dry-run wrote the file")
	}
	// write: .bak holds the previous file, the new file starts with the header
	cur, _ = os.ReadFile(src)
	code, out, errb = run(mut(true), "--no-apply")
	if code != 0 || !strings.Contains(out, "monitoring detail on\nnot applied (--no-apply); run `dmzctl apply` when ready\n") {
		t.Errorf("write: %d\n%s%s", code, out, errb)
	}
	bak, _ := os.ReadFile(src + ".bak")
	if string(bak) != string(cur) {
		t.Error(".bak is not the previous file")
	}
	if fi, _ := os.Stat(src + ".bak"); fi.Mode().Perm() != 0o600 {
		t.Errorf(".bak mode %o", fi.Mode().Perm())
	}
	now, _ := os.ReadFile(src)
	if !strings.HasPrefix(string(now), EditHeader) {
		t.Errorf("no header:\n%.200s", now)
	}
	// the same change again: no change
	if code, out, _ := run(mut(true)); code != 0 || out != "no change\n" {
		t.Errorf("repeat: %d %q", code, out)
	}
	// a change that makes the config invalid is rejected and writes nothing
	bad := func(cfg *config.Map) (string, error) { cfg.Set("bogus", int64(1)); return "x", nil }
	before, _ := os.ReadFile(src)
	code, _, errb = run(bad)
	if code != 1 || !strings.HasPrefix(errb, "change rejected, config would be invalid:\n  - bogus: unknown key\n") {
		t.Errorf("invalid: %d %s", code, errb)
	}
	if after, _ := os.ReadFile(src); string(after) != string(before) {
		t.Error("an invalid change was written")
	}
	// a refusal from the mutation is a user error
	if code, _, errb := run(func(*config.Map) (string, error) { return "", Errorf("no such thing") }); code != 1 || errb != "dmzctl: no such thing\n" {
		t.Errorf("refusal: %d %q", code, errb)
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"
	b := "l1\nl2\nL3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\n"
	want := "--- current\n+++ proposed\n@@ -1,6 +1,6 @@\n l1\n l2\n-l3\n+L3\n l4\n l5\n l6\n@@ -8,3 +8,4 @@\n l8\n l9\n l10\n+l11\n"
	if got := UnifiedDiff(a, b, "current", "proposed", 3); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := UnifiedDiff("a\n", "a\n", "x", "y", 3); got != "" {
		t.Errorf("no change: %q", got)
	}
}

func TestApplyVars_RAPPLY2(t *testing.T) {
	opt := apply.DefaultOptions()
	if err := applyVars(&opt, []string{"dmz_manage_resolv_conf=false", "dmz_rename_links=true", " dmz_validate = no "}); err != nil {
		t.Fatal(err)
	}
	if opt.ManageResolvConf || !opt.RenameLinks || opt.Validate {
		t.Errorf("%+v", opt)
	}
	for _, bad := range []string{"dmz_bogus=true", "dmz_validate=maybe", "novalue"} {
		if err := applyVars(&opt, []string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestApplyRecap_RAPPLY47: the apply output ends with the recap line the rig suites read (changed=<n>).
func TestApplyRecap_RAPPLY47(t *testing.T) {
	root := t.TempDir()
	cfg := example(t, "gateway-standalone.yml")
	for _, dir := range []string{"etc", "usr", "var", "run"} {
		_ = os.MkdirAll(filepath.Join(root, dir), 0o755)
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed (the console key is made with it)")
	}
	c, out, errb, _ := testCtx()
	c.Runner = apply.OSRunner{}                                                        // the key files must really appear for the second apply to find them
	env := map[string]string{"DMZ_ROOT": root, "DMZ_APPLY_VARS": "dmz_validate=false"} // no root here: nft -c cannot run
	c.Env = func(k string) string { return env[k] }
	if code := Execute(c, Root("dmzctl"), []string{"-c", cfg, "apply"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	first := out.String()
	if rec, err := os.ReadFile(filepath.Join(root, "var/lib/dmz/applied.json")); err != nil || !strings.Contains(string(rec), `"sha256"`) { // R-CLI-61
		t.Errorf("the in-process apply recorded no confirmed apply: %v %s", err, rec)
	}
	if !strings.Contains(first, "changed=") || strings.Contains(first, "changed=0 ") {
		t.Errorf("first apply recap:\n%s", first)
	}
	out.Reset()
	if code := Execute(c, Root("dmzctl"), []string{"-c", cfg, "apply"}); code != 0 {
		t.Fatalf("second apply exit %d: %s", code, errb)
	}
	if !strings.Contains(out.String(), "changed=0 ") {
		t.Errorf("a second apply must report changed=0:\n%s", out)
	}
}

// Q-HA-11: `validate --peer` refuses a pair whose shared zone keys differ, and accepts one that differs only in node-own keys.
func TestValidatePeer_QHA11(t *testing.T) {
	base, err := os.ReadFile(example(t, "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := write("a.yml", string(base))
	cases := []struct {
		name, peer string
		code       int
	}{
		{"one reservation differs", strings.Replace(string(base), "10.10.0.20", "10.10.0.21", 1), 1},
		{"only the address differs", strings.Replace(string(base), "10.10.0.1/24", "10.10.0.2/24", 1), 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cx, _, errb, _ := testCtx()
			code := Execute(cx, Root("dmzctl"), []string{"validate", "--peer", write("p.yml", c.peer), a})
			if code != c.code || (c.code == 1 && !strings.Contains(errb.String(), "Q-HA-11")) {
				t.Errorf("exit %d (want %d), stderr %q", code, c.code, errb.String())
			}
		})
	}
}

// TestHostFlag_SubcommandOwnHostIsNotRemote: stage 1 of the rig campaign (run 135, A.H7) showed `dmzctl dhcp reserve --host rig7 ...` taken as the
// remote transport, because the root --host and the subcommand's --host shared the key "host". The root flag has its own key; the subcommand's --host
// is the reservation's hostname (Q-REMOTE-1).
func TestHostFlag_SubcommandOwnHostIsNotRemote(t *testing.T) {
	var remote string
	old := RemoteHook
	RemoteHook = func(_ *Ctx, host string, _ *Spec, _ *Args) int { remote = host; return 0 }
	defer func() { RemoteHook = old }()
	ran := ""
	root := &Spec{Name: "dmzctl",
		Flags: []*Flag{{Names: []string{"--host"}, Dest: "remote_host", Kind: String}},
		Subs: []*Spec{{Name: "reserve", Flags: []*Flag{{Names: []string{"--host"}, Dest: "host", Kind: String}},
			Run: func(_ *Ctx, a *Args) int { ran = a.Str("host"); return 0 }}}}
	for _, tc := range []struct {
		argv                []string
		wantRemote, wantRan string
	}{
		{[]string{"reserve", "--host", "rig7"}, "", "rig7"},
		{[]string{"--host", "alice@fw", "reserve"}, "alice@fw", ""},
	} {
		remote, ran = "", ""
		c, _, _, _ := testCtx()
		if code := Execute(c, root, tc.argv); code != 0 || remote != tc.wantRemote || ran != tc.wantRan {
			t.Errorf("%v: code %d, remote %q (want %q), ran with host %q (want %q)", tc.argv, code, remote, tc.wantRemote, ran, tc.wantRan)
		}
	}
}

// TestApply_RAPPLY56_TheCLIRefusesUnderAPendingApply: an in-process apply, `--check` aside, does not run while the daemon's apply waits for its confirm.
func TestApply_RAPPLY56_TheCLIRefusesUnderAPendingApply(t *testing.T) {
	cfg := example(t, "gateway-standalone.yml")
	for _, c := range []struct{ name, record, want string }{
		{"pending", `{"id":"1761400000000000000"}`, "waiting for its confirm (1761400000000000000)"},
		{"unreadable", `{"id":`, "waiting for its confirm (unreadable)"},
		{"window ended (report-90): the rollback is running", `{"id":"7","deadline":"2020-01-01T00:00:00Z"}`, "confirm window of apply 7 has ended"},
	} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "var/lib/dmz/apply"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "var/lib/dmz/apply/pending.json"), []byte(c.record), 0o600); err != nil {
			t.Fatal(err)
		}
		cx, _, errb, run := testCtx()
		env := map[string]string{"DMZ_ROOT": root, "DMZ_APPLY_VARS": "dmz_validate=false"}
		cx.Env = func(k string) string { return env[k] }
		if code := Execute(cx, Root("dmzctl"), []string{"-c", cfg, "apply"}); code != 1 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%s: exit %d, stderr %q", c.name, code, errb)
		}
		if len(run.Log) != 0 {
			t.Errorf("%s: commands ran: %v", c.name, run.Log)
		}
		if _, err := os.Stat(filepath.Join(root, "etc/nftables.conf")); err == nil {
			t.Errorf("%s: files were written", c.name)
		}
		errb.Reset()
		if code := Execute(cx, Root("dmzctl"), []string{"-c", cfg, "apply", "--check"}); strings.Contains(errb.String(), "waiting for its confirm") {
			t.Errorf("%s: --check was refused (exit %d)", c.name, code)
		}
	}
}

// fakeDaemon serves the three routes the CLI uses on a unix socket and records what it was sent.
type fakeDaemon struct {
	sock      string
	applies   []map[string]any
	confirm   []string
	rollbacks int
	pending   bool
	status    int
	reply     string
	plan      string // the answer of POST /v1/plan; "" answers 404, as a daemon without a plan to show
}

func startFakeDaemon(t *testing.T) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{sock: filepath.Join(t.TempDir(), "d.sock"), status: 200,
		reply: `{"pending": {"id": "42", "deadline": "2026-10-27T12:05:00Z"}, "report": {"changes": ["wrote /etc/x", "reloaded y"]}}`}
	ln, err := net.Listen("unix", d.sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/apply", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		d.applies = append(d.applies, m)
		w.WriteHeader(d.status)
		_, _ = w.Write([]byte(d.reply))
	})
	mux.HandleFunc("POST /v1/plan", func(w http.ResponseWriter, r *http.Request) {
		if d.plan == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(d.plan))
	})
	mux.HandleFunc("POST /v1/confirm", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		d.confirm = append(d.confirm, m["id"])
		_, _ = w.Write([]byte(`{"confirmed": true}`))
	})
	mux.HandleFunc("POST /v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		d.rollbacks++
		_, _ = w.Write([]byte(`{"rolled_back": true}`))
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		if d.pending {
			_, _ = w.Write([]byte(`{"pending": {"id": "42"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"pending": null}`))
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return d
}

// TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon: with the daemon running, `apply` sends the document to it and waits for the confirm; --confirm-now confirms at once;
// the options that select the in-process engine keep it (Q-APPLY-10, option A).
func TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon(t *testing.T) {
	cfg := example(t, "gateway-standalone.yml")
	old := daemonConfig
	daemonConfig = cfg
	t.Cleanup(func() { daemonConfig = old })
	want, _ := os.ReadFile(cfg)

	d := startFakeDaemon(t)
	scratch := "" // a DMZ_ROOT for the in-process cases below
	run := func(args ...string) (int, string, string, *apply.FakeRunner) {
		cx, out, errb, r := testCtx()
		cx.Socket = d.sock
		if scratch != "" {
			env := cx.Env
			cx.Env = func(k string) string {
				if k == "DMZ_ROOT" {
					return scratch
				}
				return env(k)
			}
		}
		code := Execute(cx, Root("dmzctl"), append([]string{"-c", cfg}, args...))
		return code, out.String(), errb.String(), r
	}
	code, out, errb, r := run("apply")
	if code != 0 || len(d.applies) != 1 || d.applies[0]["document"] != string(want) || d.applies[0]["save"] != false {
		t.Fatalf("exit %d, %q, sent %v", code, errb, d.applies)
	}
	if !strings.Contains(out, "wrote /etc/x") || !strings.Contains(out, "changed=2 ") || !strings.Contains(out, "unless confirmed: dmzctl confirm") || len(d.confirm) != 0 {
		t.Errorf("output:\n%s\nconfirms %v", out, d.confirm)
	}
	if ran := notPackageQueries(r.Log); len(ran) != 0 { // R-APPLY-64: only the package query (and install) runs here, before the hand-over
		t.Errorf("the in-process engine ran too: %v", ran)
	}
	if code, out, _, _ = run("apply", "--confirm-now", "--window", "10"); code != 0 || len(d.confirm) != 1 || d.confirm[0] != "42" || !strings.Contains(out, "confirmed") || d.applies[1]["window_minutes"] != float64(10) {
		t.Errorf("confirm-now: exit %d, confirms %v, sent %v\n%s", code, d.confirm, d.applies[1], out)
	}
	// in-process: --check, --tags, -e, a scratch root
	n := len(d.applies)
	scratch = t.TempDir() // report-140: the in-process apply takes its restore point here, never in this host's /var/lib/dmz
	for _, args := range [][]string{{"apply", "--check"}, {"apply", "--tags", "dns"}, {"apply", "-e", "dmz_validate=false", "--check"}} {
		run(args...)
	}
	scratch = ""
	if len(d.applies) != n {
		t.Errorf("an option that selects the in-process engine went to the daemon: %d sends", len(d.applies)-n)
	}
	// a refusal from the daemon is shown, exit 1
	d.status, d.reply = 409, `{"error": "an apply is waiting for its confirm (7); confirm it, or wait for the rollback"}`
	if code, _, errb, _ = run("apply"); code != 1 || !strings.Contains(errb, "waiting for its confirm (7)") {
		t.Errorf("refusal: %d %q", code, errb)
	}
	d.status, d.reply = 422, `{"error": "the document is invalid", "errors": ["lan: required"]}`
	if code, _, errb, _ = run("apply"); code != 1 || !strings.Contains(errb, "- lan: required") {
		t.Errorf("invalid: %d %q", code, errb)
	}
	// no daemon: in-process as before (the socket is gone)
	cx, _, errb2, _ := testCtx()
	cx.Socket = filepath.Join(t.TempDir(), "none.sock")
	if code := Execute(cx, Root("dmzctl"), []string{"-c", cfg, "apply", "--check"}); code != 0 && strings.Contains(errb2.String(), "daemon") {
		t.Errorf("no daemon: %d %q", code, errb2)
	}
}

// TestConfirm_RAPPLY53_ConfirmsThePendingApply: `dmzctl confirm` asks the daemon for the pending id and confirms it.
func TestConfirm_RAPPLY53_ConfirmsThePendingApply(t *testing.T) {
	d := startFakeDaemon(t)
	cx, out, errb, _ := testCtx()
	cx.Socket = d.sock
	if code := Execute(cx, Root("dmzctl"), []string{"confirm"}); code != 1 || !strings.Contains(errb.String(), "no apply is waiting") {
		t.Errorf("nothing pending: %d %q", code, errb)
	}
	d.pending = true
	if code := Execute(cx, Root("dmzctl"), []string{"confirm"}); code != 0 || len(d.confirm) != 1 || d.confirm[0] != "42" || !strings.Contains(out.String(), "confirmed") {
		t.Errorf("pending: %d %v %q", code, d.confirm, out)
	}
	cx.Socket = filepath.Join(t.TempDir(), "none.sock")
	if code := Execute(cx, Root("dmzctl"), []string{"confirm"}); code != 1 {
		t.Errorf("no daemon: %d", code)
	}
}

// TestEdit_RAPPLY49_AnEditGoesThroughTheDaemonAndIsSavedOnConfirm: the file is not written by the CLI; the daemon saves it when the apply is confirmed.
func TestEdit_RAPPLY49_AnEditGoesThroughTheDaemonAndIsSavedOnConfirm(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.yml")
	b, _ := os.ReadFile(example(t, "gateway-standalone.yml"))
	if err := os.WriteFile(cfg, b, 0o640); err != nil {
		t.Fatal(err)
	}
	old := daemonConfig
	daemonConfig = cfg
	t.Cleanup(func() { daemonConfig = old })
	d := startFakeDaemon(t)
	cx, _, errb, _ := testCtx()
	cx.Socket = d.sock
	spec := &Spec{Name: "dmzctl", Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String}}, Subs: []*Spec{
		{Name: "edit-test", Flags: EditFlags(), Run: func(c *Ctx, a *Args) int {
			return Edit(c, a, func(m *config.Map) (string, error) { m.Set("hostname", "edited-fw"); return "set hostname", nil })
		}}}}
	if code := Execute(cx, spec, []string{"-c", cfg, "edit-test"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	if len(d.applies) != 1 || d.applies[0]["save"] != true || !strings.Contains(d.applies[0]["document"].(string), "hostname: edited-fw") {
		t.Fatalf("sent %v", d.applies)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(b) {
		t.Error("the CLI wrote the file itself; a rolled-back edit would leave it edited")
	}
	// --no-apply still writes the file, as before
	if code := Execute(cx, spec, []string{"-c", cfg, "edit-test", "--no-apply"}); code != 0 {
		t.Fatalf("no-apply exit %d", code)
	}
	if after, _ := os.ReadFile(cfg); !strings.Contains(string(after), "edited-fw") {
		t.Error("--no-apply did not write the file")
	}
}

// TestEditWith_RAPPLY49_ALiveEditGoesThroughTheDaemon: an edit with its own last step (dns override) goes through the daemon when it runs, is saved by the
// daemon on confirm and does not call its own live apply; without the daemon, or with --no-apply, the old path stands.
func TestEditWith_RAPPLY49_ALiveEditGoesThroughTheDaemon(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.yml")
	b, _ := os.ReadFile(example(t, "gateway-standalone.yml"))
	if err := os.WriteFile(cfg, b, 0o640); err != nil {
		t.Fatal(err)
	}
	old := daemonConfig
	daemonConfig = cfg
	t.Cleanup(func() { daemonConfig = old })
	d := startFakeDaemon(t)
	cx, _, errb, _ := testCtx()
	cx.Socket = d.sock
	live := 0
	spec := &Spec{Name: "dmzctl", Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String}}, Subs: []*Spec{
		{Name: "edit-test", Flags: EditFlags(), Run: func(c *Ctx, a *Args) int {
			return EditWith(c, a, func(m *config.Map) (string, error) { m.Set("hostname", "live-fw"); return "set hostname", nil },
				func(*Ctx, string, *config.Map) int { live++; return 0 })
		}}}}
	if code := Execute(cx, spec, []string{"-c", cfg, "edit-test"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	if len(d.applies) != 1 || d.applies[0]["save"] != true || !strings.Contains(d.applies[0]["document"].(string), "hostname: live-fw") {
		t.Fatalf("sent %v", d.applies)
	}
	if live != 0 {
		t.Error("the live apply ran beside the daemon")
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(b) {
		t.Error("the CLI wrote the file itself; a rolled-back edit would leave it edited")
	}
	if code := Execute(cx, spec, []string{"-c", cfg, "edit-test", "--no-apply"}); code != 0 || live != 0 {
		t.Fatalf("no-apply exit %d, live %d", code, live)
	}
	if after, _ := os.ReadFile(cfg); !strings.Contains(string(after), "live-fw") {
		t.Error("--no-apply did not write the file")
	}
}

// R-SW-46, Q-HA-35: when the plan carries a warning (the pinned DHCP servers change on the node that holds the shared WAN), `dmzctl apply` prints it before
// anything changes. At a terminal it applies only after "yes", with the plan's hash (so a pivot in between makes the daemon refuse a stale plan); any other
// answer applies nothing. --confirm-now and a script without a terminal see the warning and go on. A plan without a warning asks nothing.
func TestApply_RSW46_WarnsAndAsksBeforeTheWanInterruption(t *testing.T) {
	cfg := example(t, "gateway-standalone.yml")
	old, oldTTY := daemonConfig, StdinIsTerminal
	daemonConfig = cfg
	t.Cleanup(func() { daemonConfig, StdinIsTerminal = old, oldTTY })
	d := startFakeDaemon(t)
	d.plan = `{"hash": "h1", "warning": "WARNING: this apply changes the pinned DHCP servers (wan.dhcp_servers) on the node that holds the shared WAN."}`
	run := func(tty bool, answer string, args ...string) (int, string) {
		StdinIsTerminal = func(*Ctx) bool { return tty }
		cx, _, errb, _ := testCtx()
		cx.Socket, cx.Stdin = d.sock, strings.NewReader(answer)
		code := Execute(cx, Root("dmzctl"), append([]string{"-c", cfg}, args...))
		return code, errb.String()
	}
	code, errb := run(true, "no\n", "apply")
	if code == 0 || len(d.applies) != 0 || !strings.Contains(errb, "WARNING") || !strings.Contains(errb, "Type yes") || !strings.Contains(errb, "not applied") {
		t.Fatalf("declined: exit %d, applies %d\n%s", code, len(d.applies), errb)
	}
	if code, errb = run(true, "yes\n", "apply"); code != 0 || len(d.applies) != 1 || d.applies[0]["hash"] != "h1" {
		t.Fatalf("accepted: exit %d, sent %v\n%s", code, d.applies, errb)
	}
	if code, errb = run(false, "", "apply"); code != 0 || len(d.applies) != 2 || !strings.Contains(errb, "WARNING") || strings.Contains(errb, "Type yes") {
		t.Errorf("no terminal: exit %d, applies %d\n%s", code, len(d.applies), errb)
	}
	if code, errb = run(true, "", "apply", "--confirm-now"); code != 0 || len(d.applies) != 3 || !strings.Contains(errb, "WARNING") || strings.Contains(errb, "Type yes") {
		t.Errorf("--confirm-now: exit %d, applies %d\n%s", code, len(d.applies), errb)
	}
	d.plan = `{"hash": "h2"}`
	if code, errb = run(true, "", "apply"); code != 0 || len(d.applies) != 4 || strings.Contains(errb, "WARNING") || d.applies[3]["hash"] != "" {
		t.Errorf("no warning: exit %d, sent %v\n%s", code, d.applies[len(d.applies)-1], errb)
	}
}

// R-APPLY-46: an unknown tag is refused, and a --tags apply is not recorded as the applied configuration or a last-good point (Q-CLI-24 defects 1 and 5).
func TestApplyTags_RAPPLY46_UnknownRefusedPartialNotRecorded(t *testing.T) {
	root := t.TempDir()
	cfg := example(t, "gateway-standalone.yml")
	for _, dir := range []string{"etc", "usr", "var", "run"} {
		_ = os.MkdirAll(filepath.Join(root, dir), 0o755)
	}
	c, _, errb, _ := testCtx()
	env := map[string]string{"DMZ_ROOT": root, "DMZ_APPLY_VARS": "dmz_validate=false"}
	c.Env = func(k string) string { return env[k] }
	if code := Execute(c, Root("dmzctl"), []string{"-c", cfg, "apply", "--tags", "network,dchp"}); code == 0 || !strings.Contains(errb.String(), `unknown tag "dchp"`) {
		t.Fatalf("a misspelt tag must be refused: exit %d: %s", code, errb)
	}
	errb.Reset()
	if code := Execute(c, Root("dmzctl"), []string{"-c", cfg, "apply", "--tags", "network"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/dmz/applied.json")); err == nil {
		t.Error("a --tags apply was recorded as the applied configuration")
	}
	if ms, _ := filepath.Glob(filepath.Join(root, "var/lib/dmz/restore/*-confirm")); len(ms) > 0 {
		t.Errorf("a --tags apply took a last-good point: %v", ms)
	}
	if !strings.Contains(errb.String(), "not recorded as the applied configuration") {
		t.Errorf("the admin is not told: %s", errb)
	}
}

// notPackageQueries drops the package step of R-APPLY-64 (dmzctl installs before the daemon applies) from a command log.
func notPackageQueries(log []string) []string {
	var out []string
	for _, l := range log {
		if strings.HasPrefix(l, "pacman -T ") || strings.HasPrefix(l, "rpm -q ") {
			continue
		}
		out = append(out, l)
	}
	return out
}
