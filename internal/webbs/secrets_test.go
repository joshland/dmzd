// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const heCfg = `schema_version: 2
wan:
  ipv6:
    tunnel:
      update: {tunnel_id: 1, username: u, password_file: /etc/dmz/he/update.secret}
ha:
  auth_pass_file: /etc/dmz/ha/vrrp.secret
`

// R-WEB-37 (Q-WEB-4): the install names the exact `dmzctl secret set` command for each missing secret file, and holds the HE update timer (the
// takeover) until the HE file exists; a present file is not named, and no content is read.
func TestSecrets_RWEB37_NamesCommandsAndHoldsTheTimer(t *testing.T) {
	root := t.TempDir()
	miss, err := MissingSecrets([]byte(heCfg), root)
	if err != nil || len(miss) != 2 {
		t.Fatalf("%v %v", miss, err)
	}
	var out bytes.Buffer
	if ReportMissingSecrets(&out, miss) {
		t.Error("the timer is armed with the HE update password missing")
	}
	for _, want := range []string{"sudo dmzctl secret set /etc/dmz/he/update.secret", "sudo dmzctl secret set /etc/dmz/ha/vrrp.secret", "not armed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/dmz/he"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/dmz/he/update.secret"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	miss, _ = MissingSecrets([]byte(heCfg), root)
	out.Reset()
	if len(miss) != 1 || !ReportMissingSecrets(&out, miss) || strings.Contains(out.String(), "not armed") {
		t.Errorf("with the HE file present the takeover may go on: %v\n%s", miss, out.String())
	}
}

// TestSecrets_RWEB71_StatesNeverReadAValue: each referenced secret is set, not set (missing or empty) or not visible (a directory this user cannot
// read), and the state is all that is reported.
func TestSecrets_RWEB71_StatesNeverReadAValue(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	root := t.TempDir()
	for _, d := range []string{"etc/dmz/he", "etc/dmz/ha"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/dmz/he/update.secret"), []byte("the-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := func() map[string]string {
		st, err := SecretStates([]byte(heCfg), root)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, s := range st {
			m[s.Path] = s.State
		}
		return m
	}
	if m := got(); m["/etc/dmz/he/update.secret"] != "set" || m["/etc/dmz/ha/vrrp.secret"] != "not set" {
		t.Errorf("states %v", m)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/dmz/ha/vrrp.secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if m := got(); m["/etc/dmz/ha/vrrp.secret"] != "not set" {
		t.Errorf("an empty file: %v", m)
	}
	if err := os.Chmod(filepath.Join(root, "etc/dmz/he"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "etc/dmz/he"), 0o700) })
	if m := got(); m["/etc/dmz/he/update.secret"] != "not visible" {
		t.Errorf("a root-only directory: %v", m)
	}
}

// TestSecrets_RWEB71_WorkstationScriptSetsEachOverSSH: one block per node file with its own host (an argument, defaulting to the file's host name),
// one `ssh -t HOST sudo dmzctl secret set PATH` per secret, no value; a configuration without secrets has no script.
func TestSecrets_RWEB71_WorkstationScriptSetsEachOverSSH(t *testing.T) {
	sc := SecretScript([][]byte{[]byte("hostname: fw-a\n" + heCfg), []byte("hostname: fw-b\n" + heCfg)}, []string{"fw-a", "fw-b;rm -rf"})
	for _, want := range []string{`HOST1=${1:-fw-a}`, `HOST2=${2:-fw-brm-rf}`, `ssh -t "$HOST1" sudo dmzctl secret set /etc/dmz/he/update.secret`,
		`ssh -t "$HOST2" sudo dmzctl secret set /etc/dmz/ha/vrrp.secret`} {
		if !strings.Contains(sc, want) {
			t.Errorf("the script lacks %q:\n%s", want, sc)
		}
	}
	if SecretScript([][]byte{[]byte("hostname: x\n")}, []string{"x"}) != "" {
		t.Error("a script for a configuration that names no secret")
	}
}

// TestSecrets_RWEB71_ConsoleOffersSudoForEach: no means nothing runs; yes runs `sudo -- dmzctl secret set PATH` for each, a failure is named and the
// rest go on.
func TestSecrets_RWEB71_ConsoleOffersSudoForEach(t *testing.T) {
	miss, _ := MissingSecrets([]byte(heCfg), t.TempDir())
	var ran [][]string
	run := func(a []string) error {
		ran = append(ran, a)
		if strings.HasSuffix(a[len(a)-1], "vrrp.secret") {
			return os.ErrPermission
		}
		return nil
	}
	var out bytes.Buffer
	if set := OfferSecrets(miss, func(string) (string, bool) { return "n", true }, run, &out); set != nil || ran != nil {
		t.Fatalf("no: %v %v", set, ran)
	}
	set := OfferSecrets(miss, func(string) (string, bool) { return "yes", true }, run, &out)
	if len(ran) != 2 || strings.Join(ran[1], " ") != "sudo -- dmzctl secret set /etc/dmz/he/update.secret" {
		t.Errorf("ran %v", ran)
	}
	if len(set) != 1 || set[0] != "/etc/dmz/he/update.secret" || !strings.Contains(out.String(), "not set") {
		t.Errorf("set %v\n%s", set, out.String())
	}
}

// TestReview_RWEB71_DeviceStatesWorkstationScript: the review on the device lists each secret's state; on a workstation it holds the collapsed ssh
// script and no state of this machine.
func TestReview_RWEB71_DeviceStatesWorkstationScript(t *testing.T) {
	f := newEnforced(t)
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-6in4.yml")) // names the HE update password
	if err != nil {
		t.Fatal(err)
	}
	f.s.mu.Lock()
	f.s.edit.YAML = string(b)
	f.s.mu.Unlock()
	p := f.s.reviewPage()
	if len(p.States) == 0 || p.Script != "" {
		t.Fatalf("device: states %v script %q (files valid: %v)", p.States, p.Script, p.Files[0].Messages)
	}
	f.s.opt.Workstation = true
	body := f.do(http.MethodGet, "/review", nil, nil).Body.String()
	if !strings.Contains(body, `<details class="secscript">`) || !strings.Contains(body, "sudo dmzctl secret set /etc/dmz/he/") || strings.Contains(body, "<th>State</th>") {
		t.Errorf("workstation review:\n%s", text(body))
	}
}
