// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const probeFixture = `{"v":1,"cpu":{"model":"Test CPU","count":4},"mem_mb":8192,"storage":[{"dev":"sda","size_gb":100,"free_gb":90}],` +
	`"nics":[{"name":"enp1s0","mac":"AA:BB:CC:00:00:01","link":true,"speed_mbps":1000,"driver":"e1000e","ipv4":["192.0.2.5/24"],"ipv6":[]},` +
	`{"name":"enp2s0","mac":"aa:bb:cc:00:00:02","link":false,"speed_mbps":0,"driver":"e1000e","ipv4":[],"ipv6":[]}],` +
	`"kernel":"6.1.0","dmzd":"1.40.66","accounts":{"installer":false,"probe":true}}`

type wsCall struct {
	name string
	args []string
}

type wsFakeRunner struct {
	calls []wsCall
	keys  []string // ssh-keyscan lines, popped per wsCall
	out   string
	errs  string
	err   error
}

func (f *wsFakeRunner) Run(_ context.Context, name string, args ...string) (string, string, error) {
	f.calls = append(f.calls, wsCall{name, args})
	if name == "ssh-keyscan" {
		if len(f.keys) == 0 {
			return "", "", errors.New("no key")
		}
		k := f.keys[0]
		if len(f.keys) > 1 {
			f.keys = f.keys[1:]
		}
		return k, "", nil
	}
	return f.out, f.errs, f.err
}

func hostKeyLine(t *testing.T, host string) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	wire := []byte{0, 0, 0, 11}
	wire = append(wire, "ssh-ed25519"...)
	wire = append(wire, 0, 0, 0, 32)
	wire = append(wire, pub...)
	return host + " ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + "\n"
}

// R-WEB-58: the object parses; an unknown major version and a damaged answer are refused with a message.
func TestParseProbe_RWEB58_ParsesAndRefusesUnknownVersion(t *testing.T) {
	r, err := ParseProbe(probeFixture)
	if err != nil || r.V != 1 || len(r.NICs) != 2 || r.NICs[0].Driver != "e1000e" || r.CPU.Count != 4 {
		t.Fatalf("parse: %+v %v", r, err)
	}
	for _, tc := range []struct{ in, want string }{
		{strings.Replace(probeFixture, `"v":1`, `"v":2`, 1), "version 2"},
		{"not json", "not the probe object"},
	} {
		if _, err := ParseProbe(tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseProbe(%.20q) = %v, want %q", tc.in, err, tc.want)
		}
	}
}

// R-WEB-58: the ssh command is the fixed one (BatchMode, strict key checking against the private known_hosts, probe login), and a refused
// login names how to enable it.
func TestSSHProbe_RWEB58_CommandAndEnableHint(t *testing.T) {
	kh := filepath.Join(t.TempDir(), "known_hosts")
	fr := &wsFakeRunner{out: probeFixture}
	p := &SSHProbe{Runner: fr, KnownHosts: kh}
	if _, err := p.Probe(context.Background(), Conn{Host: "gw.example", Port: 2222, Key: "/k/id"}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fr.calls[0].args, " ")
	for _, want := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=" + kh, "-p 2222", "-i /k/id", "probe@gw.example"} {
		if !strings.Contains(got, want) {
			t.Errorf("ssh args %q lack %q", got, want)
		}
	}
	fr.out, fr.err, fr.errs = "", errors.New("exit 255"), "probe@gw.example: Permission denied (publickey)."
	if _, err := p.Probe(context.Background(), Conn{Host: "gw.example", Port: 22}); err == nil || !strings.Contains(err.Error(), "dmzctl probe enable --key FILE") {
		t.Errorf("no enable hint: %v", err)
	}
	for _, bad := range []Conn{{Host: "-oProxyCommand=x", Port: 22}, {Host: "h", Port: 0}, {Host: "h", Port: 22, Key: "-evil"}} {
		if _, err := p.Probe(context.Background(), bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// R-WEB-58: unknown -> confirmed (file 0600, folder 0700) -> known; a changed key is an error until confirmed explicitly; never silent.
func TestHostKey_RWEB58_UnknownChangedConfirmed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dot")
	kh := filepath.Join(dir, "known_hosts")
	c := Conn{Host: "gw.example", Port: 22}
	fr := &wsFakeRunner{keys: []string{hostKeyLine(t, "gw.example")}}
	p := &SSHProbe{Runner: fr, KnownHosts: kh}
	hk, err := p.Scan(context.Background(), c)
	if err != nil || !strings.HasPrefix(hk.Fingerprint, "SHA256:") {
		t.Fatalf("scan: %+v %v", hk, err)
	}
	if _, err := os.Stat(kh); err == nil {
		t.Fatal("the scan wrote known_hosts: it must not trust silently")
	}
	if p.State(c, hk) != KeyUnknown {
		t.Fatal("not unknown")
	}
	if err := p.Confirm(c, hk, false); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(kh); fi.Mode().Perm() != 0o600 {
		t.Errorf("known_hosts mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v", fi.Mode().Perm())
	}
	if p.State(c, hk) != KeyKnown {
		t.Fatal("not known after confirm")
	}
	fr.keys = []string{hostKeyLine(t, "gw.example")}
	hk2, _ := p.Scan(context.Background(), c)
	if p.State(c, hk2) != KeyChanged {
		t.Fatal("a different key is not reported as changed")
	}
	if err := p.Confirm(c, hk2, false); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a changed key was accepted without the explicit confirmation: %v", err)
	}
	if p.State(c, hk) != KeyKnown {
		t.Fatal("the refused change altered known_hosts")
	}
	if err := p.Confirm(c, hk2, true); err != nil || p.State(c, hk2) != KeyKnown {
		t.Fatalf("explicit confirmation: %v", err)
	}
	b, _ := os.ReadFile(kh)
	if strings.Count(string(b), "\n") != 1 {
		t.Errorf("the old key line was not replaced:\n%s", b)
	}
}

func wsFlow(t *testing.T, fr *wsFakeRunner) *flow {
	t.Helper()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), Code: "testcode", Workstation: true,
		Runner: fr, KnownHosts: filepath.Join(t.TempDir(), "kh")})
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: s, h: s.routes()}
	f.login("testcode")
	return f
}

// R-WEB-58, R-WEB-12: Connect shows the fingerprint and asks; after the confirmation the probe NICs are the listing source of step 1, and
// the ping gap is stated. No key file content or secret reaches the page.
func TestConnect_RWEB58_ConfirmThenNICsFeedStep1(t *testing.T) {
	fr := &wsFakeRunner{keys: []string{hostKeyLine(t, "gw.example")}, out: probeFixture}
	f := wsFlow(t, fr)
	if body := f.do("GET", "/", nil, nil).Body.String(); !strings.Contains(body, `href="/connect"`) {
		t.Error("step 1 has no Connect to a node button in workstation mode")
	}
	rec := f.do("POST", "/connect", url.Values{"host": {"gw.example"}, "port": {"22"}, "auth": {"agent"}}, nil)
	body := rec.Body.String()
	if !strings.Contains(body, "SHA256:") || !strings.Contains(body, "Confirm the host key") {
		t.Fatalf("no fingerprint confirmation:\n%s", body)
	}
	for _, c := range fr.calls {
		if c.name == "ssh" {
			t.Fatal("ssh ran before the host key was confirmed")
		}
	}
	rec = f.do("POST", "/connect/confirm", url.Values{}, nil)
	body = rec.Body.String()
	if !strings.Contains(body, "enp1s0") || !strings.Contains(body, "needs the node target") {
		t.Fatalf("result page:\n%s", body)
	}
	nics := f.s.nicsNow()
	if len(nics) != 2 || nics[0].Name != "enp1s0" || nics[0].MAC != "aa:bb:cc:00:00:01" || !nics[0].Carrier || nics[1].Carrier {
		t.Errorf("nics: %+v", nics)
	}
	if page := f.do("GET", "/", nil, nil).Body.String(); !strings.Contains(page, "enp2s0") {
		t.Error("step 1 does not list the probed NICs")
	}
}

// R-WEB-58: a changed key is refused until the explicit second confirmation.
func TestConnect_RWEB58_ChangedKeyNeedsExplicitConfirm(t *testing.T) {
	fr := &wsFakeRunner{keys: []string{hostKeyLine(t, "gw.example")}, out: probeFixture}
	f := wsFlow(t, fr)
	f.do("POST", "/connect", url.Values{"host": {"gw.example"}, "port": {"22"}}, nil)
	f.do("POST", "/connect/confirm", url.Values{}, nil)
	f.s.ws.mu.Lock()
	f.s.ws.result = nil
	f.s.ws.mu.Unlock()
	fr.keys = []string{hostKeyLine(t, "gw.example")}
	body := f.do("POST", "/connect", url.Values{"host": {"gw.example"}, "port": {"22"}}, nil).Body.String()
	if !strings.Contains(body, "NOT the key confirmed before") {
		t.Fatalf("no changed-key warning:\n%s", body)
	}
	body = f.do("POST", "/connect/confirm", url.Values{}, nil).Body.String()
	if !strings.Contains(body, "changed since it was confirmed") || len(f.s.nicsNow()) != 0 && f.s.ws.result != nil {
		t.Fatalf("changed key accepted without the checkbox:\n%s", body)
	}
	body = f.do("POST", "/connect/confirm", url.Values{"replace": {"yes"}}, nil).Body.String()
	if !strings.Contains(body, "enp1s0") {
		t.Fatalf("explicit confirmation did not read the node:\n%s", body)
	}
}

// R-WEB-57, R-WEB-58: a node session does not offer Connect (no CanProbe); the route refuses.
func TestConnect_RWEB57_NotOfferedOnANodeTarget(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	if body := f.do("GET", "/", nil, nil).Body.String(); strings.Contains(body, `href="/connect"`) {
		t.Error("a node session offers Connect")
	}
	if rec := f.do("GET", "/connect", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("GET /connect on a node = %d", rec.Code)
	}
}

// R-WEB-57: the capability table.
func TestTargets_RWEB57_CapabilityTable(t *testing.T) {
	for _, tc := range []struct {
		t    FlowTarget
		name string
		want Caps
	}{
		{NodeTarget{}, "node", Caps{CanInstall: true}},
		{DeviceTarget{}, "device", Caps{CanProbe: true}},
		{TerraformTarget{}, "terraform", Caps{CanWritePlan: true}},
	} {
		if tc.t.Name() != tc.name || tc.t.Can() != tc.want {
			t.Errorf("%s: %q %+v", tc.name, tc.t.Name(), tc.t.Can())
		}
	}
	for _, tc := range []struct {
		opt  Options
		want Caps
	}{
		{Options{}, Caps{CanInstall: true}},
		{Options{Workstation: true}, Caps{CanProbe: true, CanWritePlan: true}},
		{Options{Targets: []FlowTarget{TerraformTarget{}}}, Caps{CanWritePlan: true}},
	} {
		tc.opt.Listen = "127.0.0.1:8444"
		s, err := New(tc.opt)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.TargetCan(); got != tc.want {
			t.Errorf("%+v: %+v, want %+v", tc.opt, got, tc.want)
		}
	}
	if _, err := (DevicePinger{}).Ping(netip.MustParseAddr("192.0.2.1")); err == nil || !strings.Contains(err.Error(), "needs the node target") {
		t.Errorf("ping note: %v", err)
	}
	var argv []string
	err := NodeTarget{Self: "/bin/dmzd-webbs", RunSudo: func(a []string) error { argv = a; return nil }}.Install("/tmp/g.yml", true)
	if err != nil || strings.Join(argv, " ") != "sudo -- /bin/dmzd-webbs install /tmp/g.yml --replace" {
		t.Errorf("install argv %v %v", argv, err)
	}
	var gotDir string
	tt := TerraformTarget{Dir: "/plan", Write: func(d string, n []PlanNode) error { gotDir = d; return nil }}
	if err := tt.WritePlan([]PlanNode{{Name: "a", Doc: []byte("x: 1")}}); err != nil || gotDir != "/plan" {
		t.Errorf("write plan: %v %q", err, gotDir)
	}
	if err := (TerraformTarget{}).WritePlan(nil); err == nil {
		t.Error("a target without a writer wrote")
	}
}

// R-WEB-56: the socket is mode 0600 in a 0700 folder, serves the login, and is removed on close; the default path follows XDG_RUNTIME_DIR.
func TestWorkstation_RWEB56_SocketModesAndServes(t *testing.T) {
	if got := SocketPath(func(string) string { return "/run/user/1" }, "/h"); got != "/run/user/1/dmzd-webbs.sock" {
		t.Errorf("xdg path %s", got)
	}
	if got := SocketPath(func(string) string { return "" }, "/h"); got != "/h/.dmzd/webbs.sock" {
		t.Errorf("home path %s", got)
	}
	dir := filepath.Join(t.TempDir(), "run")
	sock := filepath.Join(dir, "webbs.sock")
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), Code: "testcode", Workstation: true, Socket: sock})
	if err != nil {
		t.Fatal(err)
	}
	closeSock, err := s.serveSocket()
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v", fi.Mode().Perm())
	}
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get("http://localhost/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusSeeOther && resp.Header.Get("Location") == "/login" {
		t.Errorf("the socket (0600, this account only) asked for the code: %d %s (R-WEB-74)", resp.StatusCode, resp.Header.Get("Location"))
	}
	closeSock()
	if _, err := os.Stat(sock); err == nil {
		t.Error("socket left behind")
	}
	if err := os.WriteFile(sock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(sock); err == nil {
		t.Error("a regular file was replaced by a socket")
	}
}
