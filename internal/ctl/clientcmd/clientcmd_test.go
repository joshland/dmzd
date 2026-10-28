// SPDX-License-Identifier: GPL-2.0-only

package clientcmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// fakeWG answers wg genkey with the next private key and wg pubkey with its public key; no wg is ever run.
type fakeWG struct {
	privs   []string
	n       int
	missing bool
	fail    string
	log     []string
}

func pubOf(priv string) string { return key(priv[0] + 1) }

func (f *fakeWG) Run(_ context.Context, c apply.Cmd) apply.Result {
	f.log = append(f.log, c.String())
	if f.missing {
		return apply.Result{Err: exec.ErrNotFound}
	}
	if f.fail != "" && c.Argv[1] == f.fail {
		return apply.Result{Code: 1, Stderr: "boom\n"}
	}
	switch c.Argv[1] {
	case "genkey":
		p := f.privs[f.n%len(f.privs)]
		f.n++
		return apply.Result{Stdout: p + "\n"}
	case "pubkey":
		return apply.Result{Stdout: pubOf(strings.TrimSpace(c.Stdin)) + "\n"}
	}
	return apply.Result{}
}

type rig struct {
	t      *testing.T
	dir    string
	tmp    string
	wg     *fakeWG
	tty    bool
	passed [][]string
	pcode  int
	perr   error
	now    time.Time
}

func newRig(t *testing.T) *rig {
	tmp := t.TempDir()
	return &rig{t: t, tmp: tmp, dir: filepath.Join(tmp, "client"), wg: &fakeWG{privs: []string{key(10), key(20)}}, now: time.Unix(1700000000, 0)}
}

func (r *rig) run(stdin string, argv ...string) (int, string, string) {
	var out, errb bytes.Buffer
	c := &cli.Ctx{Prog: "dmz-client", Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(stdin), Env: func(string) string { return "" },
		Runner: r.wg, Now: func() time.Time { return r.now }, Ctx: context.Background()}
	d := &Deps{Home: "/home/x", IsTTY: func() bool { return r.tty }, Pass: func(_ *cli.Ctx, argv []string) (int, error) {
		r.passed = append(r.passed, argv)
		return r.pcode, r.perr
	}}
	rc := Main(c, d, append([]string{"--dir", r.dir}, argv...))
	return rc, out.String(), errb.String()
}

func (r *rig) must(stdin string, argv ...string) string {
	r.t.Helper()
	rc, out, err := r.run(stdin, argv...)
	if rc != 0 {
		r.t.Fatalf("%v: rc %d %s", argv, rc, err)
	}
	return out
}

func (r *rig) response(name, tunnel string, allowed ...string) string {
	resp, err := enrol.NewResponse(name, key(99), "vpn.example.net:51820", "10.99.0.4/24", tunnel, []string{"10.10.0.254"}, allowed, "", 25)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp.Encode()
}

func (r *rig) prepare() {
	r.must("", "init")
	r.must("", "request", "--name", "josh-laptop", "--tunnel", "wgr0", "--out", filepath.Join(r.tmp, "r.txt"))
}

func mode(t *testing.T, p string) os.FileMode {
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestClient_RCLI35_FullFlow(t *testing.T) {
	r := newRig(t)
	out := r.must("", "init")
	pub := pubOf(key(10))
	fp, _ := enrol.Fingerprint(pub)
	want := "created " + r.dir + "/private.key (0600)\npublic key:  " + pub + "\nfingerprint: " + fp + "\n"
	if out != want {
		t.Errorf("init output %q", out)
	}
	if mode(t, r.dir+"/private.key") != 0o600 || mode(t, r.dir+"/public.key") != 0o644 {
		t.Error("key modes")
	}
	// idempotent
	out = r.must("", "init")
	if out != "key already exists in "+r.dir+" (use --force to replace it)\npublic key:  "+pub+"\nfingerprint: "+fp+"\n" {
		t.Errorf("%q", out)
	}
	req := filepath.Join(r.tmp, "req.txt")
	rc, out, errs := r.run("", "request", "--name", "josh-laptop", "--tunnel", "wgr0", "--out", req)
	if rc != 0 || out != "" || errs != "request written to "+req+"\n\nfingerprint: "+fp+"\nSend the blob to the firewall admin and read them the fingerprint.\n" {
		t.Errorf("request %d %q %q", rc, out, errs)
	}
	b, _ := os.ReadFile(req)
	if !strings.HasSuffix(string(b), "\n") || mode(t, req) != 0o644 || mode(t, r.dir+"/pending/josh-laptop.json") != 0o600 {
		t.Error("request file")
	}
	got, err := enrol.DecodeRequest(string(b))
	if err != nil || got.PublicKey != pub || got.Tunnel != "wgr0" || got.Created != 1700000000 {
		t.Errorf("%+v %v", got, err)
	}
	respFile := filepath.Join(r.tmp, "resp.txt")
	os.WriteFile(respFile, []byte(r.response("josh-laptop", "wgr0", "0.0.0.0/0")), 0o644)
	out = r.must("", "import", respFile, "--yes")
	sfp, _ := enrol.Fingerprint(key(99))
	wantOut := "server fingerprint: " + sfp + "\n  endpoint:   vpn.example.net:51820\n  address:    10.99.0.4/24\n  routes:     0.0.0.0/0\n" +
		"  NOTE: all your traffic will go through the firewall (full routing)\nwrote " + r.dir + "/wgr0.conf (0600). Bring it up with: dmz-client up wgr0\n"
	if out != wantOut {
		t.Errorf("import output:\n%s", out)
	}
	conf, _ := os.ReadFile(r.dir + "/wgr0.conf")
	for _, s := range []string{"PrivateKey = " + key(10), "PublicKey = " + key(99), "AllowedIPs = 0.0.0.0/0", "Endpoint = vpn.example.net:51820"} {
		if !strings.Contains(string(conf), s) {
			t.Errorf("conf lacks %q", s)
		}
	}
	if mode(t, r.dir+"/wgr0.conf") != 0o600 {
		t.Error("conf mode")
	}
	if _, err := os.Stat(r.dir + "/pending/josh-laptop.json"); err == nil {
		t.Error("pending kept")
	}
	if _, err := os.Stat(r.dir + "/wgr0.conf.tmp"); err == nil {
		t.Error("tmp left")
	}
}

func TestClient_RCLI35_Import(t *testing.T) {
	sfp, _ := enrol.Fingerprint(key(99))
	for _, c := range []struct {
		name  string
		args  []string
		stdin string
		tty   bool
		in    string // answer, with a TTY
		rc    int
		err   string
		conf  bool
	}{
		{"stdin yes", []string{"--yes"}, "R", false, "", 0, "", true},
		{"no tty no yes", nil, "R", false, "", 1, "dmz-client: not confirmed; use --yes or --fingerprint FP to proceed non-interactively\n", false},
		{"tty yes", nil, "R", true, "y\n", 0, "", true},
		{"tty no", nil, "R", true, "n\n", 1, "not confirmed", false},
		{"fingerprint wrong", []string{"--fingerprint", "AAAA-BBBB-CCCC-DDDD"}, "R", false, "", 1,
			"dmz-client: fingerprint does not match the one you expected; NOT installing\n", false},
		{"fingerprint lower and padded", []string{"--fingerprint", " " + strings.ToLower(sfp) + " "}, "R", false, "", 0, "", true},
		{"garbage", []string{"--yes"}, "hello", false, "", 1, "dmz-client: ", false},
		{"wrong name", []string{"--yes"}, "NAME", false, "", 1, "no pending request named 'someone-else'", false},
		{"wrong tunnel", []string{"--yes"}, "TUN", false, "", 1, "response is for tunnel 'other' but the request asked for 'wgr0'", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.prepare()
			r.tty = c.tty
			in := c.stdin
			switch in {
			case "R":
				in = r.response("josh-laptop", "wgr0", "10.99.0.0/24")
			case "NAME":
				in = r.response("someone-else", "wgr0", "10.99.0.0/24")
			case "TUN":
				in = r.response("josh-laptop", "other", "10.99.0.0/24")
			}
			if c.tty {
				// the blob comes from a file, stdin carries the answer
				f := filepath.Join(r.tmp, "resp")
				os.WriteFile(f, []byte(in), 0o644)
				rc, out, errs := r.run(c.in, append([]string{"import", f}, c.args...)...)
				r.check(t, rc, out, errs, c.rc, c.err, c.conf)
				if !strings.Contains(out, "Does the fingerprint match what the admin told you? [y/N] ") {
					t.Errorf("no prompt: %q", out)
				}
				return
			}
			rc, out, errs := r.run(in, append([]string{"import", "-"}, c.args...)...)
			r.check(t, rc, out, errs, c.rc, c.err, c.conf)
		})
	}
}

func (r *rig) check(t *testing.T, rc int, out, errs string, wantRC int, wantErr string, conf bool) {
	t.Helper()
	if rc != wantRC || !strings.Contains(errs, wantErr) {
		t.Errorf("rc %d err %q out %q", rc, errs, out)
	}
	if _, err := os.Stat(r.dir + "/wgr0.conf"); (err == nil) != conf {
		t.Errorf("conf exists %v, want %v", err == nil, conf)
	}
}

func TestClient_RENR10_KeyReplaced(t *testing.T) {
	r := newRig(t)
	r.prepare()
	r.must("", "init", "--force")
	rc, _, errs := r.run(r.response("josh-laptop", "wgr0", "10.99.0.0/24"), "import", "-", "--yes")
	if rc != 1 || errs != "dmz-client: our key changed since the request was made; send a new request\n" {
		t.Errorf("%d %q", rc, errs)
	}
}

func TestClient_RCLI35_Errors(t *testing.T) {
	r := newRig(t)
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"request", "--name", "x1"}, "dmz-client: no key in " + r.dir + ": run `dmz-client init` first\n"},
		{[]string{"import", "-"}, "dmz-client: no key in " + r.dir + ": run `dmz-client init` first\n"},
		{[]string{"up"}, "dmz-client: give the tunnel name (none configured)\n"},
		{[]string{"up", "nope"}, "dmz-client: " + r.dir + "/nope.conf does not exist\n"},
	} {
		if rc, _, errs := r.run("", c.argv...); rc != 1 || errs != c.want {
			t.Errorf("%v: %d %q", c.argv, rc, errs)
		}
	}
	r.must("", "init")
	if rc, _, _ := r.run("", "request", "--name", "Bad Name"); rc != 1 {
		t.Error("bad name")
	}
	if _, err := os.Stat(r.dir + "/pending/Bad Name.json"); err == nil {
		t.Error("pending written for a bad name")
	}
	// wg failures
	r2 := newRig(t)
	r2.wg.fail = "genkey"
	if rc, _, errs := r2.run("", "init"); rc != 1 || errs != "dmz-client: wg genkey failed: boom\n" {
		t.Errorf("%d %q", rc, errs)
	}
	r2.wg.fail = "pubkey"
	if rc, _, errs := r2.run("", "init"); rc != 1 || errs != "dmz-client: wg pubkey failed: boom\n" {
		t.Errorf("%d %q", rc, errs)
	}
	r2.wg.fail, r2.wg.missing = "", true
	if rc, _, errs := r2.run("", "init"); rc != 1 || !strings.Contains(errs, "wg genkey failed: wg: command not found (install wireguard-tools)") {
		t.Errorf("%d %q", rc, errs)
	}
}

func TestClient_RCLI35_UpDownStatus(t *testing.T) {
	r := newRig(t)
	r.prepare()
	r.must(r.response("josh-laptop", "wgr0", "10.99.0.0/24"), "import", "-", "--yes")
	r.pcode = 3
	for _, c := range []struct {
		argv []string
		want []string
	}{
		{[]string{"up"}, []string{"wg-quick", "up", r.dir + "/wgr0.conf"}},
		{[]string{"down", "wgr0"}, []string{"wg-quick", "down", r.dir + "/wgr0.conf"}},
		{[]string{"status"}, []string{"wg", "show"}},
		{[]string{"status", "wgr0"}, []string{"wg", "show", "wgr0"}},
	} {
		r.passed = nil
		if rc, _, _ := r.run("", c.argv...); rc != 3 || len(r.passed) != 1 || strings.Join(r.passed[0], " ") != strings.Join(c.want, " ") {
			t.Errorf("%v: rc %d %v", c.argv, rc, r.passed)
		}
	}
	r.pcode, r.perr = 0, exec.ErrNotFound
	if rc, _, errs := r.run("", "up"); rc != 1 || errs != "dmz-client: wg-quick: command not found (install wireguard-tools)\n" {
		t.Errorf("%d %q", rc, errs)
	}
	// ambiguous
	for _, n := range []string{"a", "b"} {
		os.WriteFile(r.dir+"/"+n+".conf", []byte("x"), 0o600)
	}
	if rc, _, errs := r.run("", "up"); rc != 1 || errs != "dmz-client: give the tunnel name (a, b, wgr0)\n" {
		t.Errorf("%d %q", rc, errs)
	}
}

func TestClient_RCLI35_NoCommandAndUsage(t *testing.T) {
	r := newRig(t)
	var out bytes.Buffer
	c := &cli.Ctx{Prog: "dmz-client", Stdout: &out, Stderr: &bytes.Buffer{}, Env: func(string) string { return "" }, Runner: r.wg, Ctx: context.Background()}
	if rc := Main(c, &Deps{Home: "/h"}, nil); rc != 2 || !strings.Contains(out.String(), "init") {
		t.Errorf("no command: %d %q", rc, out.String())
	}
	if rc, _, _ := r.run("", "request"); rc != 2 {
		t.Errorf("missing --name: %d", rc)
	}
}

func TestClient_RENR10_DefaultDir(t *testing.T) {
	for _, c := range []struct {
		root     bool
		xdg, dir string
	}{{true, "/x", "/etc/dmz-client"}, {false, "/x", "/x/dmz-client"}, {false, "", "/home/u/.config/dmz-client"}} {
		spec := Spec(&cli.Ctx{Env: func(string) string { return c.xdg }}, &Deps{IsRoot: c.root, Home: "/home/u"})
		if spec.Flags[0].Default != c.dir {
			t.Errorf("%+v: %s", c, spec.Flags[0].Default)
		}
	}
}

func TestClient_RENR8_EndToEnd(t *testing.T) {
	doc, err := config.Load(filepath.Join("..", "..", "..", "reference", "examples", "gateway-ha-vpn.yml"))
	if err != nil {
		t.Skip(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t)
	r.must("", "init")
	blob := r.must("", "request", "--name", "newdev", "--tunnel", "wgr0")
	req, err := enrol.DecodeRequest(blob)
	if err != nil {
		t.Fatal(err)
	}
	a, err := enrol.Approve(m, req, enrol.ApproveOpts{}, func(string) (string, string, error) { return key(99) + "\n", "/x", nil })
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Response(enrol.AllowedIPs(m, a.Tunnel, &model.Policy{Default: "allow"}), "")
	if err != nil {
		t.Fatal(err)
	}
	out := r.must(resp.Encode(), "import", "-", "--fingerprint", resp.ServerFingerprint)
	if !strings.Contains(out, "address:    "+a.IP.String()+"/24") {
		t.Errorf("%s", out)
	}
	conf, _ := os.ReadFile(r.dir + "/wgr0.conf")
	if !strings.Contains(string(conf), "PrivateKey = "+key(10)) || !strings.Contains(string(conf), "PublicKey = "+key(99)) {
		t.Errorf("%s", conf)
	}
}

// Differential: the formula's bin/dmz-client, with a fake wg on PATH, against this program (R-CLI-35).
func TestClient_RCLI35_DiffPython(t *testing.T) {
	py, err := exec.LookPath("python3")
	script, _ := filepath.Abs(filepath.Join("..", "..", "..", "..", "dmz-formula", "bin", "dmz-client"))
	if _, e := os.Stat(script); err != nil || e != nil {
		t.Skip("python3 or the formula is not available")
	}
	bin := t.TempDir()
	priv, pub := key(10), pubOf(key(10))
	fake := "#!/bin/sh\ncase \"$1\" in genkey) echo " + priv + ";; pubkey) cat >/dev/null; echo " + pub + ";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "wg"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	tmp := t.TempDir()
	pyDir, goDir := filepath.Join(tmp, "py"), filepath.Join(tmp, "go")
	resp, _ := enrol.NewResponse("josh-laptop", key(99), "vpn.example.net:51820", "10.99.0.4/24", "wgr0", []string{"10.10.0.254"}, []string{"0.0.0.0/0"}, "", 25)
	respFile := filepath.Join(tmp, "resp.txt")
	os.WriteFile(respFile, []byte(resp.Encode()), 0o644)

	runPy := func(dir string, args ...string) (int, string, string) {
		cmd := exec.Command(py, append([]string{"-I", script, "--dir", dir}, args...)...)
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		rc := 0
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Skip(err)
			}
			rc = ee.ExitCode()
		}
		return rc, o.String(), e.String()
	}
	runGo := func(dir string, args ...string) (int, string, string) {
		var o, e bytes.Buffer
		c := &cli.Ctx{Prog: "dmz-client", Stdout: &o, Stderr: &e, Stdin: strings.NewReader(""), Env: func(string) string { return "" },
			Runner: apply.OSRunner{}, Now: time.Now, Ctx: context.Background()}
		rc := Main(c, &Deps{Home: "/h", IsTTY: func() bool { return false }}, append([]string{"--dir", dir}, args...))
		return rc, o.String(), e.String()
	}
	norm := func(s string, dir string) string { return strings.ReplaceAll(s, dir, "DIR") }
	steps := [][]string{{"init"}, {"init"}, {"request", "--name", "josh-laptop", "--tunnel", "wgr0", "--comment", "hi"},
		{"request", "--name", "x1"}, {"request", "--name", "Bad Name"}, {"import", respFile}, {"import", respFile, "--yes"}}
	for _, s := range steps {
		prc, pout, perr := runPy(pyDir, s...)
		grc, gout, gerr := runGo(goDir, s...)
		if s[0] == "request" && prc == 0 && len(s) > 3 {
			// the blob embeds the clock: compare decoded
			pb, _ := enrol.DecodeRequest(strings.TrimSpace(pout))
			gb, _ := enrol.DecodeRequest(strings.TrimSpace(gout))
			pb.Created, gb.Created = 0, 0
			if pb != gb || pb.Name == "" {
				t.Errorf("%v: blobs %+v %+v", s, pb, gb)
			}
			pout, gout = "", ""
		}
		if prc != grc || norm(pout, pyDir) != norm(gout, goDir) {
			t.Errorf("%v: rc %d/%d\npy out %q\ngo out %q", s, prc, grc, pout, gout)
		}
		if s[0] != "import" || len(s) < 3 { // python's OS error texts differ; only compare stderr of our own messages
			if norm(perr, pyDir) != norm(gerr, goDir) && !strings.Contains(perr, "Errno") {
				t.Errorf("%v: stderr\npy %q\ngo %q", s, perr, gerr)
			}
		}
	}
	for _, f := range []string{"private.key", "public.key", "wgr0.conf", "pending/x1.json"} {
		pb, pe := os.ReadFile(filepath.Join(pyDir, f))
		gb, ge := os.ReadFile(filepath.Join(goDir, f))
		if (pe == nil) != (ge == nil) || string(pb) != string(gb) {
			t.Errorf("%s differs:\npy %q\ngo %q", f, pb, gb)
		}
	}
}
