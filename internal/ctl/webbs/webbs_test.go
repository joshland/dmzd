// SPDX-License-Identifier: GPL-2.0-only

package webbsctl

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/helpcmd"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

var now = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

func runIt(t *testing.T, root string, env map[string]string, run *apply.FakeRunner, argv ...string) (int, string, string) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return env[k]
		},
		Now: func() time.Time { return now }, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"webbs"}, argv...))
	return rc, out.String(), errb.String()
}

func inactive() *apply.FakeRunner {
	r := &apply.FakeRunner{}
	r.On(`systemctl is-active`, apply.Result{Code: 3})
	return r
}

func TestWebbsOn_RWEB59_StartsATransientUnitAsANonRootUser(t *testing.T) {
	cases := []struct {
		name     string
		installr bool
		env      map[string]string
		argv     []string
		user     string
		network  bool
	}{
		{"installer account", true, map[string]string{"SUDO_USER": "bob"}, nil, "User=installer", false},
		{"sudo user", false, map[string]string{"SUDO_USER": "bob"}, nil, "User=bob", false},
		{"nobody", false, nil, nil, "User=nobody", false},
		{"root as sudo user is not used", false, map[string]string{"SUDO_USER": "root"}, nil, "User=nobody", false},
		{"network address", false, nil, []string{"--listen", "10.0.0.5:8444", "--for", "90m"}, "User=nobody", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := userExists
			userExists = func(n string) bool { return tc.installr && n == "installer" }
			defer func() { userExists = old }()
			root := t.TempDir()
			run := inactive()
			rc, out, errb := runIt(t, root, tc.env, run, append([]string{"on"}, tc.argv...)...)
			if rc != 0 {
				t.Fatalf("rc %d %s %s", rc, out, errb)
			}
			l := run.Ran("systemd-run")
			if len(l) != 1 {
				t.Fatalf("systemd-run calls: %v", run.Log)
			}
			for _, want := range []string{"--unit=dmz-webbs", "RuntimeMaxSec=", tc.user, "/usr/bin/dmzd-webbs", "--announce " + filepath.Join(root, "run/dmz/webbs-mode"), "--announce-until 2026-11-22T"} {
				if !strings.Contains(l[0], want) {
					t.Errorf("command lacks %q: %s", want, l[0])
				}
			}
			if strings.Contains(l[0], "User=root") || (strings.Contains(l[0], "--network") != tc.network) {
				t.Errorf("user or --network wrong: %s", l[0])
			}
			if tc.network && !strings.Contains(out, "network address") {
				t.Errorf("no warning for a network address: %s", out)
			}
		})
	}
}

func TestWebbsOn_RWEB59_RuntimeLimitAndRefusals(t *testing.T) {
	run := inactive()
	if rc, _, _ := runIt(t, t.TempDir(), nil, run, "on"); rc != 0 || !strings.Contains(run.Ran("systemd-run")[0], "RuntimeMaxSec=14400") {
		t.Errorf("default is 4h: %v", run.Log)
	}
	for _, argv := range [][]string{{"on", "--for", "soon"}, {"on", "--listen", "example.org:8444"}, {"on", "--listen", "nonsense"}} {
		run := inactive()
		if rc, _, _ := runIt(t, t.TempDir(), nil, run, argv...); rc == 0 || len(run.Ran("systemd-run")) != 0 {
			t.Errorf("%v accepted", argv)
		}
	}
	running := &apply.FakeRunner{} // is-active exits 0
	if rc, _, errb := runIt(t, t.TempDir(), nil, running, "on"); rc == 0 || !strings.Contains(errb, "already on") || len(running.Ran("systemd-run")) != 0 {
		t.Errorf("second start: %d %s", rc, errb)
	}
}

func TestWebbsOff_RWEB59_StopsTheUnitAndRemovesTheFile(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "run/dmz/webbs-mode")
	_ = os.MkdirAll(filepath.Dir(f), 0o755)
	_ = os.WriteFile(f, []byte(`{"webbs_code":"w"}`), 0o644)
	run := &apply.FakeRunner{}
	if rc, _, _ := runIt(t, root, nil, run, "off"); rc != 0 || len(run.Ran("systemctl stop dmz-webbs")) != 1 {
		t.Errorf("off: %v", run.Log)
	}
	if _, err := os.Stat(f); err == nil {
		t.Error("mode file still there")
	}
}

func TestWebbsStatus_RWEB59_OffOnAndPairing(t *testing.T) {
	root := t.TempDir()
	if _, out, _ := runIt(t, root, nil, inactive(), "status"); !strings.Contains(out, "off") {
		t.Errorf("off: %s", out)
	}
	f := filepath.Join(root, "run/dmz/webbs-mode")
	_ = os.MkdirAll(filepath.Dir(f), 0o755)
	_ = webbs.WriteAnnounce(f, webbs.Announcement{WebbsCode: "abcd2345", PairingCode: "wxyz6789", Pairing: true})
	_, out, _ := runIt(t, root, nil, &apply.FakeRunner{}, "status")
	for _, w := range []string{"on", "abcd2345", "pairing mode:  on", "wxyz6789"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q: %s", w, out)
		}
	}
}

func TestAnnounce_RWEB59_WritesAtomicallyWorldReadableAndSwitchesPairing(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "webbs-mode")
	var walls []string
	an := &webbs.Announcer{Path: f, Until: now, Wall: func(m string) error { walls = append(walls, m); return nil }}
	steps := []struct {
		a     webbs.Announcement
		walls int
	}{
		{webbs.Announcement{WebbsCode: "w1", PairingCode: "p1", Pairing: false}, 0},
		{webbs.Announcement{WebbsCode: "w1", PairingCode: "p1", Pairing: true}, 1},
		{webbs.Announcement{WebbsCode: "w1", PairingCode: "p1", Pairing: true}, 1}, // unchanged: no second message
		{webbs.Announcement{WebbsCode: "", PairingCode: "p1", Pairing: true}, 1},   // login code used up
		{webbs.Announcement{WebbsCode: "", PairingCode: "p1", Pairing: false}, 2},
	}
	for i, s := range steps {
		if err := an.Update(s.a); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(f)
		if err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("step %d: %v %v", i, err, st)
		}
		if len(walls) != s.walls {
			t.Errorf("step %d: %d wall messages, want %d", i, len(walls), s.walls)
		}
		if es, _ := os.ReadDir(d); len(es) != 1 {
			t.Errorf("step %d: stray files %v", i, es)
		}
	}
	if !strings.Contains(walls[0], "ENABLED") || !strings.Contains(walls[0], "09:00") || !strings.Contains(walls[1], "ENDED") {
		t.Errorf("wall texts: %q", walls)
	}
	_ = an.Update(webbs.Announcement{PairingCode: "p1", Pairing: true})
	an.Close()
	if _, err := os.Stat(f); err == nil {
		t.Error("file kept after Close")
	}
	if len(walls) != 4 || !strings.Contains(walls[3], "ENDED") {
		t.Errorf("Close must tell the consoles when pairing was on: %q", walls)
	}
	an2 := &webbs.Announcer{Path: f, Wall: func(string) error { return errors.New("no wall") }}
	if err := an2.Update(webbs.Announcement{WebbsCode: "x", Pairing: true}); err != nil {
		t.Errorf("a failing wall must not fail the update: %v", err)
	}
}

// R-WEB-59 with R-CLI-60: what the announce code writes is what the console login message shows, on two lines.
func TestAnnounce_RWEB59_MotdShowsBothCodes(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, helpcmd.WebbsModeFile)
	if f != filepath.Join(root, ModeFile) {
		t.Fatalf("ModeFile %q differs from helpcmd %q", ModeFile, helpcmd.WebbsModeFile)
	}
	_ = os.MkdirAll(filepath.Dir(f), 0o755)
	motd := func() string {
		out, errb := &bytes.Buffer{}, &bytes.Buffer{}
		c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: &apply.FakeRunner{},
			Env: func(k string) string {
				if k == "DMZ_ROOT" {
					return root
				}
				return ""
			}, Now: func() time.Time { return now }, Ctx: context.Background()}
		cli.Execute(c, cli.Root("dmzctl"), []string{"motd"})
		return out.String()
	}
	an := &webbs.Announcer{Path: f}
	_ = an.Update(webbs.Announcement{WebbsCode: "abcd2345", PairingCode: "wxyz6789", Pairing: true})
	out := motd()
	var wl, pl string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "abcd2345") {
			wl = l
		}
		if strings.Contains(l, "wxyz6789") {
			pl = l
		}
	}
	if wl == "" || pl == "" || wl == pl {
		t.Fatalf("both codes on their own lines:\n%s", out)
	}
	_ = an.Update(webbs.Announcement{WebbsCode: "", PairingCode: "wxyz6789", Pairing: true})
	if out := motd(); strings.Contains(out, "abcd2345") || !strings.Contains(out, "wxyz6789") {
		t.Errorf("a used login code must go and the pairing code stay:\n%s", out)
	}
	an.Close()
	if out := motd(); strings.Contains(out, "wxyz6789") || strings.Contains(out, "webbs code") {
		t.Errorf("webbs mode is off but the MOTD names a code:\n%s", out)
	}
}
