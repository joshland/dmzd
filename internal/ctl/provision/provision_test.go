// SPDX-License-Identifier: GPL-2.0-only

package provision

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

var now = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

const ipJSON = `[{"ifname":"lo","addr_info":[{"local":"127.0.0.1","prefixlen":8}]},
{"ifname":"lan0","addr_info":[{"local":"10.9.0.5","prefixlen":24}]}]`

func fakeBox() *apply.FakeRunner {
	r := &apply.FakeRunner{}
	r.On(`^ip -j addr`, apply.Result{Stdout: ipJSON})
	r.On(`^nft --echo`, apply.Result{Stdout: "add rule inet dmz input iifname \"lan0\" tcp dport 8444 accept comment \"dmzd-provision\" # handle 77\n"})
	r.On(`systemctl is-active`, apply.Result{Code: 3})
	// the chain as nft lists it: an unrelated rule (handle 12) and ours (handle 77); only ours may ever be deleted
	r.On(`^nft -a list chain inet dmz input`, apply.Result{Stdout: "table inet dmz {\n\tchain input {\n\t\ttcp dport 22 accept # handle 12\n\t\tiifname \"lan0\" ip saddr 10.9.0.0/24 tcp dport 8444 accept comment \"dmzd-provision\" # handle 77\n\t}\n}\n"})
	r.On(`ssh-keygen -lf`, apply.Result{Stdout: "256 SHA256:abc root@box (ED25519)\n"})
	r.On(`^/usr/bin/dmzd-webbs -h`, apply.Result{Code: 2, Stderr: "Usage of dmzd-webbs:\n  -apply-api string\n    \tthe provisioning listener\n"})
	return r
}

func runIt(t *testing.T, root string, run *apply.FakeRunner, at time.Time, argv ...string) (int, string, string) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: func() time.Time { return at }, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"provision"}, argv...))
	return rc, out.String(), errb.String()
}

func writeAnnounce(t *testing.T, root string) {
	t.Helper()
	p := filepath.Join(root, "run/dmz/webbs-mode")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(`{"webbs_code":"LOGIN-42","pairing_code":"PAIR-7","pairing":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProvisionStart_RCLI73_CommandSequenceAndState(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	rc, out, errb := runIt(t, root, run, now, "start", "--address", "10.9.0.5")
	if rc != 0 {
		t.Fatalf("rc %d %s %s", rc, out, errb)
	}
	// order: sshd, the installer account (R-SEC-46), webbs, the firewall opening, the expiry timer
	order := []string{"systemctl enable --now sshd.service", "useradd", "systemd-run --unit=dmz-webbs", "nft --echo --handle insert rule inet dmz input iifname lan0 ip saddr 10.9.0.0/24 tcp dport 8444 accept", "systemd-run --unit=dmz-provision-expire"}
	last := -1
	for _, w := range order {
		i := run.Index(w)
		if i < 0 || i < last {
			t.Fatalf("%q missing or out of order (%d after %d): %v", w, i, last, run.Log)
		}
		last = i
	}
	if l := run.Ran("systemd-run --unit=dmz-webbs"); len(l) != 1 || !strings.Contains(l[0], "--listen 10.9.0.5:8444") || !strings.Contains(l[0], "--network") || !strings.Contains(l[0], "RuntimeMaxSec=86400") {
		t.Errorf("webbs unit: %v", l)
	}
	st := ReadState(root)
	if st == nil || st.Address != "10.9.0.5" || st.Iface != "lan0" || st.Net != "10.9.0.0/24" || st.Handle != 77 || st.URL != "https://10.9.0.5:8444/" || !st.Expires.Equal(now.Add(24*time.Hour)) {
		t.Errorf("state: %+v", st)
	}
	if fi, err := os.Stat(filepath.Join(root, "var/lib/dmz/provision.json")); err != nil || fi.Mode().Perm()&0o022 != 0 {
		t.Errorf("state file: %v %v", fi, err)
	}
}

func TestProvisionStart_RCLI73_SecondStartRefreshesTheWindow(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	if rc, _, e := runIt(t, root, run, now, "start", "--address", "10.9.0.5", "--for", "2h"); rc != 0 {
		t.Fatal(e)
	}
	run2 := fakeBox()
	run2.On(`systemctl is-active`, apply.Result{Code: 0}, apply.Result{Code: 3}) // webbs runs, then is stopped
	later := now.Add(time.Hour)
	if rc, _, e := runIt(t, root, run2, later, "start", "--address", "10.9.0.5", "--for", "3h"); rc != 0 {
		t.Fatal(e)
	}
	if len(run2.Ran("nft delete rule inet dmz input handle 77")) != 1 || len(run2.Ran("systemctl stop dmz-webbs")) != 1 || len(run2.Ran("systemd-run --unit=dmz-webbs")) != 1 {
		t.Errorf("refresh sequence: %v", run2.Log)
	}
	st := ReadState(root)
	if !st.Start.Equal(now) || !st.Expires.Equal(later.Add(3*time.Hour)) {
		t.Errorf("start kept, expiry moved: %+v", st)
	}
}

func TestProvisionStart_RCLI73_Refusals(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"no address", []string{"start"}, "needs --address"},
		{"host name", []string{"start", "--address", "box.example.org"}, "not a usable IP"},
		{"wildcard", []string{"start", "--address", "0.0.0.0"}, "not a usable IP"},
		{"loopback", []string{"start", "--address", "127.0.0.1"}, "not a usable IP"},
		{"not on the box", []string{"start", "--address", "10.1.1.1"}, "not an address of this box"},
		{"window too long", []string{"start", "--address", "10.9.0.5", "--for", "8d"}, "1m to 7d"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			run := fakeBox()
			rc, _, errb := runIt(t, root, run, now, tc.argv...)
			if rc == 0 || !strings.Contains(errb, tc.want) {
				t.Fatalf("rc %d, stderr %q lacks %q", rc, errb, tc.want)
			}
			if len(run.Ran("systemctl enable")) != 0 || len(run.Ran("nft --echo")) != 0 || ReadState(root) != nil {
				t.Errorf("a refusal changed the box: %v", run.Log)
			}
		})
	}
}

func TestProvisionStart_RCLI73_NonRootIsRefused(t *testing.T) {
	// without DMZ_ROOT the root check is real; the test process is not root in CI, and where it is the geteuid override stands in
	old := geteuid
	geteuid = func() int { return 1000 }
	defer func() { geteuid = old }()
	for _, sub := range []string{"start", "off", "terraform"} {
		run := fakeBox()
		out, errb := &bytes.Buffer{}, &bytes.Buffer{}
		c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: run,
			Env: func(string) string { return "" }, Now: func() time.Time { return now }, Ctx: context.Background()}
		args := []string{"provision", sub}
		if sub == "start" {
			args = append(args, "--address", "10.9.0.5")
		}
		if rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, args); rc == 0 || !strings.Contains(errb.String(), "needs root") || len(run.Log) != 0 {
			t.Errorf("%s: rc %d %q %v", sub, rc, errb.String(), run.Log)
		}
	}
}

func TestProvisionOff_RCLI73_UndoesEverythingAndIsIdempotent(t *testing.T) {
	root := t.TempDir()
	if rc, _, e := runIt(t, root, fakeBox(), now, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatal(e)
	}
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755) // the fake useradd made no account: put it there
	_ = os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\ninstaller:x:1000:1000::/home/installer:/bin/sh\n"), 0o644)
	run := fakeBox()
	if rc, out, _ := runIt(t, root, run, now, "off"); rc != 0 || !strings.Contains(out, "off") {
		t.Fatalf("off: %d %s", rc, out)
	}
	for _, w := range []string{"nft delete rule inet dmz input handle 77", "systemctl stop dmz-webbs", "userdel -f -r installer", "systemctl stop dmz-provision-expire.timer"} {
		if len(run.Ran(w)) != 1 {
			t.Errorf("%q not run once: %v", w, run.Log)
		}
	}
	if ReadState(root) != nil {
		t.Error("state file remains")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sudoers.d/dmz-installer")); err == nil {
		t.Error("installer sudoers remains (R-SEC-46)")
	}
	run = fakeBox() // a second off: no state, no handle, still succeeds and deletes no rule
	if rc, _, _ := runIt(t, root, run, now, "off"); rc != 0 || len(run.Ran("nft delete")) != 0 {
		t.Errorf("second off: %v", run.Log)
	}
}

func TestProvisionStatus_RCLI74_CodesPinAndNoToken(t *testing.T) {
	root := t.TempDir()
	if rc, _, e := runIt(t, root, fakeBox(), now, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatal(e)
	}
	writeAnnounce(t, root)
	_ = os.MkdirAll(filepath.Join(root, "etc/ssh"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key.pub"), []byte("ssh-ed25519 AAAA root@box\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/api-tokens.json"), []byte(`[{"id":"1","hash":"SECRETHASH"}]`), 0o600)
	rc, out, _ := runIt(t, root, fakeBox(), now.Add(time.Hour), "status")
	if rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	for _, want := range []string{"on until 2026-11-23T09:00:00Z", "https://10.9.0.5:8444/", "LOGIN-42", "PAIR-7", "SHA256:abc", "no API certificate yet", "installer:"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"SECRETHASH", "dmzt_", "password"} {
		if strings.Contains(out, bad) {
			t.Errorf("status prints %q:\n%s", bad, out)
		}
	}
	_, js, _ := runIt(t, root, fakeBox(), now.Add(time.Hour), "status", "--json")
	var doc StatusDoc
	if err := json.Unmarshal([]byte(js), &doc); err != nil || !doc.On || doc.LoginCode != "LOGIN-42" || len(doc.SSHHostKeys) != 1 {
		t.Errorf("json: %v %+v", err, doc)
	}
}

func TestProvisionStatus_RCLI73_OffAndExpired(t *testing.T) {
	root := t.TempDir()
	if _, out, _ := runIt(t, root, fakeBox(), now, "status"); !strings.Contains(out, "provisioning mode: off") {
		t.Errorf("off: %s", out)
	}
	if rc, _, e := runIt(t, root, fakeBox(), now, "start", "--address", "10.9.0.5", "--for", "1h"); rc != 0 {
		t.Fatal(e)
	}
	run := fakeBox()
	_, out, _ := runIt(t, root, run, now.Add(2*time.Hour), "status")
	if !strings.Contains(out, "expired") || !strings.Contains(out, "provisioning mode: off") || len(run.Ran("nft delete rule inet dmz input handle 77")) != 1 || ReadState(root) != nil {
		t.Errorf("expired status did not clean up: %s %v", out, run.Log)
	}
}

func TestProvisionTerraform_RCLI74_TokenFileAndDocument(t *testing.T) {
	root := t.TempDir()
	if rc, _, e := runIt(t, root, fakeBox(), now, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatal(e)
	}
	rc, out, errb := runIt(t, root, fakeBox(), now, "terraform")
	if rc != 0 {
		t.Fatalf("rc %d %s", rc, errb)
	}
	tf := filepath.Join(root, "var/lib/dmz/provision-terraform.token")
	fi, err := os.Stat(tf)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", fi, err)
	}
	secret, _ := os.ReadFile(tf)
	if !strings.HasPrefix(string(secret), "dmzt_") {
		t.Errorf("token file content")
	}
	if strings.Contains(out, strings.TrimSpace(string(secret))) {
		t.Errorf("the secret is printed:\n%s", out)
	}
	var doc map[string]string
	first := out[:strings.Index(out, "}")+1]
	if err := json.Unmarshal([]byte(first), &doc); err != nil || doc["endpoint"] != "https://10.9.0.5:8443" || doc["token_file"] != "/var/lib/dmz/provision-terraform.token" {
		t.Errorf("document: %v %s", err, out)
	}
	db, _ := os.ReadFile(filepath.Join(root, "etc/dmz/api-tokens.json"))
	if !strings.Contains(string(db), `"apply"`) || strings.Contains(string(db), strings.TrimSpace(string(secret))) {
		t.Errorf("token database: %s", db)
	}
	// without provisioning mode an address is needed
	root2 := t.TempDir()
	if rc, _, e := runIt(t, root2, fakeBox(), now, "terraform"); rc == 0 || !strings.Contains(e, "--address") {
		t.Errorf("no address: %d %s", rc, e)
	}
}

func TestProvisionStart_RWEB65_OpeningIsOneRuleOnTheManagementInterface(t *testing.T) {
	cases := []struct{ name, json, addr, want string }{
		{"v4", ipJSON, "10.9.0.5", "iifname lan0 ip saddr 10.9.0.0/24 tcp dport 8444 accept"},
		{"v6", `[{"ifname":"lan0","addr_info":[{"local":"fd00:1::5","prefixlen":64}]}]`, "fd00:1::5", "iifname lan0 ip6 saddr fd00:1::/64 tcp dport 8444 accept"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := fakeBox()
			run.On(`^ip -j addr`, apply.Result{Stdout: tc.json})
			if rc, _, e := runIt(t, t.TempDir(), run, now, "start", "--address", tc.addr); rc != 0 {
				t.Fatal(e)
			}
			l := run.Ran("nft --echo")
			if len(l) != 1 || !strings.Contains(l[0], tc.want) || !strings.Contains(l[0], "insert rule inet dmz input") || strings.Contains(l[0], "wan") {
				t.Errorf("rule: %v", l)
			}
		})
	}
	// a failed insertion ends what start began
	run := fakeBox()
	run.On(`^nft --echo`, apply.Result{Code: 1, Stderr: "no such table"})
	root := t.TempDir()
	if rc, _, e := runIt(t, root, run, now, "start", "--address", "10.9.0.5"); rc == 0 || !strings.Contains(e, "firewall opening") || ReadState(root) != nil || len(run.Ran("systemctl stop dmz-webbs")) != 1 {
		t.Errorf("failed insert: %d %s %v", rc, e, run.Log)
	}
}

func TestProvisionStart_RSEC46_InstallerAccountOnAConfiguredBoxWithoutForce(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	if err := os.WriteFile(filepath.Join(root, "etc/dmz/gateway.yml"), []byte("schema: 2\n"), 0o644); err != nil { // the minimal configuration exists by then
		t.Fatal(err)
	}
	run := fakeBox()
	if rc, _, e := runIt(t, root, run, now, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatalf("refused on a configured box: %s", e)
	}
	if len(run.Ran("useradd")) != 1 || len(run.Ran("chpasswd")) != 1 {
		t.Errorf("account not made: %v", run.Log)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sudoers.d/dmz-installer")); err != nil {
		t.Errorf("sudoers: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/ssh/sshd_config.d/dmz-installer.conf")); err != nil {
		t.Errorf("ssh deny (console only): %v", err)
	}
}

// R-WEB-65: a saved handle is never trusted (nft reuses handles after a rebuild): only the rule with our comment, found by listing, is deleted.
func TestProvisionOff_RWEB65_DeletesOnlyTheCommentedRule(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	at := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	if rc, _, e := runIt(t, root, run, at, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatalf("start: %d %s", rc, e)
	}
	st := ReadState(root)
	st.Handle = 12 // a stale handle that now names another rule
	_ = os.WriteFile(filepath.Join(root, StateFile), mustJSON(t, st), 0o644)
	run.Log = nil
	if rc, _, e := runIt(t, root, run, at, "off"); rc != 0 {
		t.Fatalf("off: %d %s", rc, e)
	}
	log := strings.Join(run.Log, "\n")
	if strings.Contains(log, "handle 12") || !strings.Contains(log, "nft delete rule inet dmz input handle 77") {
		t.Errorf("only the commented rule is deleted:\n%s", log)
	}
}

// R-WEB-65: after an apply rebuilt the ruleset, reinsert puts the opening back and records the new handle; off or expired, it does nothing.
func TestProvisionReinsert_RWEB65_PutsTheOpeningBack(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	at := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	if rc, _, _ := runIt(t, root, run, at, "reinsert"); rc != 0 || len(run.Ran("nft --echo")) != 0 {
		t.Fatalf("off: reinsert must do nothing: rc %d %v", rc, run.Log)
	}
	runIt(t, root, run, at, "start", "--address", "10.9.0.5")
	run.Log = nil
	if rc, out, e := runIt(t, root, run, at.Add(time.Hour), "reinsert"); rc != 0 || !strings.Contains(out, "is back") {
		t.Fatalf("reinsert: %d %s %s", rc, out, e)
	}
	if len(run.Ran("nft --echo --handle insert rule inet dmz input iifname lan0 ip saddr 10.9.0.0/24 tcp dport 8444 accept comment dmzd-provision")) != 1 {
		t.Errorf("the opening is not inserted again:\n%s", strings.Join(run.Log, "\n"))
	}
	run.Log = nil
	if rc, _, _ := runIt(t, root, run, at.Add(30*24*time.Hour), "reinsert"); rc != 0 || len(run.Ran("nft --echo")) != 0 {
		t.Errorf("expired: nothing is inserted: %v", run.Log)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// R-CLI-73, R-SEC-44: webbs and both expiry timers are transient units, gone after a reboot (local KVM test 2026-11-22: `provision status` said on, webbs
// was not running and nothing would ever remove the installer account). start enables dmz-provision-resume.service; at boot its reinsert starts webbs and
// the two timers again for the time that is left; after the window it ends provisioning and removes the account; the end disables the unit.
func TestProvisionReinsert_RCLI73_AfterARebootEverythingComesBackOrEnds(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	if rc, out, e := runIt(t, root, run, now, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatalf("start: %d %s %s", rc, out, e)
	}
	if len(run.Ran("systemctl enable "+ResumeUnit)) != 1 {
		t.Errorf("start does not enable %s: %v", ResumeUnit, run.Log)
	}
	// the account exists (the fake useradd wrote nothing)
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\ninstaller:x:1000:1000::/home/installer:/usr/lib/dmz/installer-shell\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// after a reboot, two hours in: nothing is active (the fake says inactive to every is-active)
	run.Log = nil
	if rc, out, e := runIt(t, root, run, now.Add(2*time.Hour), "reinsert"); rc != 0 {
		t.Fatalf("reinsert: %d %s %s", rc, out, e)
	}
	left := "79200" // 22 h of the 24 h window
	for _, w := range []string{"systemd-run --unit=dmz-webbs --collect --property=RuntimeMaxSec=" + left, "systemd-run --unit=dmz-provision-expire --on-active=" + left + "s",
		"systemd-run --unit=dmz-installer-expire --on-active=" + left + "s", "nft --echo --handle insert rule inet dmz input iifname lan0"} {
		if len(run.Ran(w)) != 1 {
			t.Errorf("after a reboot %q is not run once:\n%s", w, strings.Join(run.Log, "\n"))
		}
	}
	// while everything runs, a reinsert (after an apply) only puts the opening back
	run.On(`systemctl is-active`, apply.Result{})
	run.Log = nil
	runIt(t, root, run, now.Add(3*time.Hour), "reinsert")
	if n := len(run.Ran("systemd-run")); n != 0 {
		t.Errorf("nothing is missing, nothing may be started: %v", run.Log)
	}
	// booted after the window: provisioning ends, the account goes, the unit is disabled
	run.On(`systemctl is-active`, apply.Result{Code: 3})
	run.Log = nil
	if rc, out, _ := runIt(t, root, run, now.Add(25*time.Hour), "reinsert"); rc != 0 || !strings.Contains(out, "expired") {
		t.Fatalf("expired reinsert: %d %s", rc, out)
	}
	for _, w := range []string{"userdel", "systemctl disable " + ResumeUnit} {
		if len(run.Ran(w)) == 0 {
			t.Errorf("after the window %q is not run:\n%s", w, strings.Join(run.Log, "\n"))
		}
	}
	if len(run.Ran("systemd-run")) != 0 || ReadState(root) != nil {
		t.Errorf("after the window nothing starts and the state is gone: %v", run.Log)
	}
}

// TestProvisionStart_RSEC48_WebbsTokenIsACredentialOnly: start mints one apply-scope token into its own file (0600), writes the secret to the credential
// file (0600) that the webbs unit loads with LoadCredential and points webbs at the provisioning listener; the secret is on no command line, and the
// main token file is untouched. off removes both files.
func TestProvisionStart_RSEC48_WebbsTokenIsACredentialOnly(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	if rc, _, e := runIt(t, root, run, now, "start", "--address", "10.9.0.5"); rc != 0 {
		t.Fatal(e)
	}
	db, cred := filepath.Join(root, paths.ProvisionTokens), filepath.Join(root, paths.ProvisionWebbsCred)
	for _, p := range []string{db, cred} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, err, fi)
		}
	}
	b, _ := os.ReadFile(cred)
	secret := strings.TrimSpace(string(b))
	tk, ok := (&api.Tokens{Path: db}).Lookup(secret)
	if !ok || tk.Scope != "apply" || tk.Name != "provision-webbs" {
		t.Fatalf("the credential is not the file's token: %v %+v", ok, tk)
	}
	if l, _ := (&api.Tokens{Path: db}).List(); len(l) != 1 {
		t.Errorf("the token file holds %d tokens, want 1", len(l))
	}
	if _, err := os.Stat(filepath.Join(root, "etc/dmz/api-tokens.json")); err == nil {
		t.Error("the main token file was written")
	}
	units := run.Ran("systemd-run --unit=dmz-webbs")
	if len(units) != 1 {
		t.Fatalf("webbs unit: %v", run.Log)
	}
	line := units[0]
	for _, w := range []string{"--property=LoadCredential=apply-token:" + paths.ProvisionWebbsCred, "--apply-api https://127.0.0.1:8443"} {
		if !strings.Contains(line, w) {
			t.Errorf("the unit lacks %q: %s", w, line)
		}
	}
	for _, l := range run.Log {
		if strings.Contains(l, secret) {
			t.Errorf("the secret is on a command line: %s", l)
		}
	}
	if rc, _, e := runIt(t, root, fakeBox(), now, "start", "--address", "10.9.0.5"); rc != 0 { // a refresh replaces the token
		t.Fatal(e)
	}
	if _, ok := (&api.Tokens{Path: db}).Lookup(secret); ok {
		t.Error("the old token still works after a second start")
	}
	if rc, _, e := runIt(t, root, fakeBox(), now, "off"); rc != 0 {
		t.Fatal(e)
	}
	for _, p := range []string{db, cred} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s remains after off", p)
		}
	}
}

// TestProvisionStart_RSEC48_OlderWebbsStartsWithoutTheApplyAPI: a dmzd-webbs that does not list --apply-api (released before it, R-WEB-27) is started
// without the flag, so it runs, and the admin is told the page cannot apply (rig run 1328: the old webbs refused the flag and did not start).
func TestProvisionStart_RSEC48_OlderWebbsStartsWithoutTheApplyAPI(t *testing.T) {
	root := t.TempDir()
	run := fakeBox()
	run.On(`^/usr/bin/dmzd-webbs -h`, apply.Result{Code: 2, Stderr: "Usage of dmzd-webbs:\n  -listen string\n    \tADDR:PORT\n"})
	rc, out, e := runIt(t, root, run, now, "start", "--address", "10.9.0.5")
	if rc != 0 {
		t.Fatal(e)
	}
	units := run.Ran("systemd-run --unit=dmz-webbs")
	if len(units) != 1 || strings.Contains(units[0], "--apply-api") {
		t.Fatalf("the unit passes --apply-api to a webbs that does not know it: %v", units)
	}
	if !strings.Contains(out, "cannot apply from the page") {
		t.Errorf("no note: %q", out)
	}
}
