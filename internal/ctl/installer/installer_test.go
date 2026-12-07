// SPDX-License-Identifier: GPL-2.0-only

package installer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

var now = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

func runIt(t *testing.T, root, stdin string, argv ...string) (int, string, string, *apply.FakeRunner) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	run := &apply.FakeRunner{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(stdin), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: func() time.Time { return now }, Ctx: context.Background()}
	r := &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec(), ProbeSpec()}}
	rc := cli.Execute(c, r, argv)
	return rc, out.String(), errb.String(), run
}

func writePasswd(t *testing.T, root string, names ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("root:x:0:0::/root:/bin/bash\n")
	for _, n := range names {
		b.WriteString(n + ":x:1000:1000::/home/" + n + ":/bin/sh\n")
	}
	p := filepath.Join(root, "etc/passwd")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

const wantSudoers = `# dmzd installer account (R-SEC-44): a fixed list of commands, no shell, no ALL. Removed by ` + "`dmzctl installer disable`" + `.
installer ALL=(root) NOPASSWD: /usr/bin/dmzd-webbs install /var/lib/dmz/installer/gateway.yml
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl host check
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl host takeover
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl host confirm
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl host rollback
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl bootstrap --yes
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl bootstrap --status
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl bootstrap rollback
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl webbs on
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl webbs off
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl webbs status
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl emergency listen-on *
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl emergency off
installer ALL=(root) NOPASSWD: /usr/bin/dmzctl emergency status
`

func TestInstaller_RSEC44_SudoersIsExactlyTheDocumentedList(t *testing.T) {
	if got := Sudoers(); got != wantSudoers {
		t.Fatalf("sudoers text differs:\n%s", got)
	}
	for _, bad := range []string{"ALL=(ALL)", "NOPASSWD: ALL", "/bin/sh", "bash", "backup", "restore"} {
		if strings.Contains(Sudoers(), bad) {
			t.Errorf("sudoers contains %q", bad)
		}
	}
	root := t.TempDir()
	rc, _, errb, run := runIt(t, root, "", "installer", "enable")
	if rc != 0 {
		t.Fatalf("enable: %d %s", rc, errb)
	}
	b, err := os.ReadFile(filepath.Join(root, SudoersFile))
	if err != nil || string(b) != wantSudoers {
		t.Fatalf("the written sudoers file: %v\n%s", err, b)
	}
	if st, _ := os.Stat(filepath.Join(root, SudoersFile)); st.Mode().Perm() != 0o440 {
		t.Errorf("mode %v", st.Mode())
	}
	if run.Index("visudo -cf") < 0 {
		t.Errorf("visudo did not run: %v", run.Log)
	}
	if _, err := os.Stat(filepath.Join(root, SudoersFile+".new")); err == nil {
		t.Error("the staging file is left")
	}
}

func TestInstaller_RSEC44_VisudoFailureLeavesNoSudoers(t *testing.T) {
	root := t.TempDir()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	run := &apply.FakeRunner{}
	run.On(`^visudo`, apply.Result{Code: 1, Stderr: "syntax error"})
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		}, Now: func() time.Time { return now }, Ctx: context.Background()}
	if rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, []string{"installer", "enable"}); rc == 0 {
		t.Fatal("enable succeeded with a sudoers file visudo rejects")
	}
	for _, f := range []string{SudoersFile, SudoersFile + ".new"} {
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			t.Errorf("%s exists", f)
		}
	}
}

func TestInstaller_RSEC44_EnableAccountPasswordSshAndTimer(t *testing.T) {
	root := t.TempDir()
	rc, out, errb, run := runIt(t, root, "", "installer", "enable", "--for", "2d")
	if rc != 0 {
		t.Fatalf("%d %s", rc, errb)
	}
	if len(run.Ran("useradd -m -s "+InstallerShell+" installer")) != 1 {
		t.Errorf("useradd: %v", run.Log)
	}
	if len(run.Ran("chpasswd")) != 1 || strings.Contains(strings.Join(run.Log, "\n"), DefaultPassword+"\n") {
		t.Errorf("chpasswd: %v", run.Log)
	}
	if len(run.Ran("chage -E 2026-11-25 installer")) != 1 { // 2d from the 22nd is the 24th, expiry the day after
		t.Errorf("chage: %v", run.Log)
	}
	if len(run.Ran("systemd-run --unit=dmz-installer-expire --on-active=172800s")) != 1 || !strings.Contains(strings.Join(run.Ran("systemd-run"), ""), "installer disable") {
		t.Errorf("timer: %v", run.Log)
	}
	b, _ := os.ReadFile(filepath.Join(root, InstallerSshd))
	if !strings.Contains(string(b), "DenyUsers installer") || string(b) != SshdDropin() {
		t.Errorf("sshd drop-in: %s", b)
	}
	// the password is on stdin of chpasswd only: in no file below the root, in no logged command, never printed except as the documented default
	_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			if data, _ := os.ReadFile(p); strings.Contains(string(data), InstallerUser+":"+DefaultPassword) || strings.Contains(string(data), "password "+DefaultPassword) {
				t.Errorf("the password is in %s", p)
			}
		}
		return nil
	})
	if strings.Contains(errb, InstallerUser+":"+DefaultPassword) {
		t.Errorf("stderr: %s", errb)
	}
	writePasswd(t, root, "installer")
	rc, status, _, _ := runIt(t, root, "", "installer", "status")
	if rc != 0 || !strings.Contains(status, "ENABLED until 2026-11-24") {
		t.Errorf("status: %q (enable said %q)", status, out)
	}
}

func TestInstaller_RSEC44_DisableIsIdempotent(t *testing.T) {
	root := t.TempDir()
	if rc, _, e, _ := runIt(t, root, "", "installer", "enable"); rc != 0 {
		t.Fatal(e)
	}
	writePasswd(t, root, "installer")
	for i := 0; i < 2; i++ {
		rc, _, errb, run := runIt(t, root, "", "installer", "disable")
		if rc != 0 {
			t.Fatalf("run %d: %d %s", i, rc, errb)
		}
		if i == 0 && len(run.Ran("userdel -f -r installer")) != 1 {
			t.Errorf("userdel: %v", run.Log)
		}
		if run.Index("systemctl stop dmz-installer-expire.timer") < 0 {
			t.Errorf("the timer is not stopped: %v", run.Log)
		}
		for _, f := range []string{SudoersFile, InstallerSshd, installerState} {
			if _, err := os.Stat(filepath.Join(root, f)); err == nil {
				t.Errorf("run %d: %s remains", i, f)
			}
		}
		writePasswd(t, root) // the account is gone for the second run
	}
}

func TestInstaller_RSEC44_EnableRefusesOnAConfiguredBox(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "etc/dmz/gateway.yml")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, []byte("schema: 2\n"), 0o644)
	rc, _, errb, run := runIt(t, root, "", "installer", "enable")
	if rc == 0 || !strings.Contains(errb, "configured") || len(run.Log) != 0 {
		t.Fatalf("rc %d %q %v", rc, errb, run.Log)
	}
	if rc, _, _, _ := runIt(t, root, "", "installer", "enable", "--force"); rc != 0 {
		t.Errorf("--force: %d", rc)
	}
}

func TestInstaller_RSEC44_DurationLimits(t *testing.T) {
	cases := []struct {
		in string
		ok bool
		d  time.Duration
	}{
		{"", true, 24 * time.Hour}, {"90m", true, 90 * time.Minute}, {"7d", true, 7 * 24 * time.Hour}, {"168h", true, 168 * time.Hour},
		{"8d", false, 0}, {"169h", false, 0}, {"30s", false, 0}, {"0", false, 0}, {"-1h", false, 0}, {"soon", false, 0}, {"xd", false, 0},
	}
	for _, tc := range cases {
		d, err := ParseFor(tc.in)
		if (err == nil) != tc.ok || (tc.ok && d != tc.d) {
			t.Errorf("%q: %v %v", tc.in, d, err)
		}
	}
	rc, _, _, run := runIt(t, t.TempDir(), "", "installer", "enable", "--for", "8d")
	if rc == 0 || len(run.Log) != 0 {
		t.Errorf("8d: %d %v", rc, run.Log)
	}
}

func TestInstaller_RSEC44_ShellWithoutDialog(t *testing.T) {
	old := DialogHook
	defer func() { DialogHook = old }()
	DialogHook = nil
	rc, out, _, _ := runIt(t, t.TempDir(), "", "installer", "shell")
	if rc != 1 || !strings.Contains(out, "the installer dialog is not available in this build") {
		t.Errorf("%d %q", rc, out)
	}
	DialogHook = func(c *cli.Ctx, _ *cli.Args) int { c.Println("dialog"); return 7 }
	if rc, out, _, _ := runIt(t, t.TempDir(), "", "installer", "shell"); rc != 7 || out != "dialog\n" {
		t.Errorf("hook: %d %q", rc, out)
	}
}

func TestInstaller_RSEC44_ShellScriptIsInstalled(t *testing.T) {
	b, err := os.ReadFile("../../../packaging/arch/installer-shell")
	if err != nil || string(b) != ShellScript {
		t.Fatalf("installer-shell: %v\n%s", err, b)
	}
	pkg, _ := os.ReadFile("../../../packaging/arch/PKGBUILD")
	if !strings.Contains(string(pkg), `packaging/arch/installer-shell "$pkgdir/usr/lib/dmz/installer-shell"`) {
		t.Error("the PKGBUILD does not install the installer shell")
	}
	if InstallerShell != "/usr/lib/dmz/installer-shell" {
		t.Error(InstallerShell)
	}
}

func TestProbe_RSEC44_EnableWritesKeyForcedCommandAndDropin(t *testing.T) {
	root := t.TempDir()
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample admin@ws"
	rc, _, errb, run := runIt(t, root, key+"\n", "probe", "enable", "--key-stdin", "--for", "1h")
	if rc != 0 {
		t.Fatalf("%d %s", rc, errb)
	}
	b, _ := os.ReadFile(filepath.Join(root, ProbeKeys))
	if string(b) != `restrict,command="/usr/bin/dmzctl host probe" `+key+"\n" {
		t.Errorf("authorized keys: %s", b)
	}
	d, _ := os.ReadFile(filepath.Join(root, ProbeSshd))
	for _, want := range []string{"Match User probe", "AuthorizedKeysFile /etc/dmz/probe_authorized_keys", "ForceCommand /usr/bin/dmzctl host probe", "PermitTTY no", "AllowTcpForwarding no", "X11Forwarding no"} {
		if !strings.Contains(string(d), want) {
			t.Errorf("drop-in lacks %q", want)
		}
	}
	if len(run.Ran("useradd -m -s /bin/sh probe")) != 1 || run.Index("chpasswd") >= 0 || len(run.Ran("systemd-run --unit=dmz-probe-expire --on-active=3600s")) != 1 {
		t.Errorf("commands: %v", run.Log)
	}
	// a key file works too
	kf := filepath.Join(t.TempDir(), "k.pub")
	_ = os.WriteFile(kf, []byte(key+"\n"), 0o600)
	if rc, _, e, _ := runIt(t, t.TempDir(), "", "probe", "enable", "--key", kf); rc != 0 {
		t.Errorf("--key: %s", e)
	}
}

func TestProbe_RSEC44_RejectsOptionsMultiLineAndNoKey(t *testing.T) {
	cases := []struct{ name, stdin string }{
		{"options", `command="/bin/sh" ssh-ed25519 AAAA x` + "\n"},
		{"two lines", "ssh-ed25519 AAAA x\nssh-ed25519 BBBB y\n"},
		{"empty", ""},
		{"junk", "hello\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			rc, _, _, run := runIt(t, root, tc.stdin, "probe", "enable", "--key-stdin")
			if rc == 0 || len(run.Log) != 0 {
				t.Errorf("rc %d %v", rc, run.Log)
			}
			if _, err := os.Stat(filepath.Join(root, ProbeKeys)); err == nil {
				t.Error("key file written")
			}
		})
	}
	if rc, _, _, _ := runIt(t, t.TempDir(), "", "probe", "enable"); rc == 0 {
		t.Error("no key given succeeded")
	}
}

func TestProbe_RSEC44_DisableRemovesEverythingTwice(t *testing.T) {
	root := t.TempDir()
	if rc, _, e, _ := runIt(t, root, "ssh-ed25519 AAAA x\n", "probe", "enable", "--key-stdin"); rc != 0 {
		t.Fatal(e)
	}
	writePasswd(t, root, "probe")
	for i := 0; i < 2; i++ {
		if rc, _, e, run := runIt(t, root, "", "probe", "disable"); rc != 0 {
			t.Fatal(e)
		} else if i == 0 && len(run.Ran("userdel -f -r probe")) != 1 {
			t.Errorf("userdel: %v", run.Log)
		}
		for _, f := range []string{ProbeKeys, ProbeSshd, probeState} {
			if _, err := os.Stat(filepath.Join(root, f)); err == nil {
				t.Errorf("%s remains", f)
			}
		}
		writePasswd(t, root)
	}
}

// R-SEC-44: the installer's login shell is listed in /etc/shells, once, and taken out again by disable. Arch's console login runs pam_shells, which
// refused the account ("User has an invalid shell '/usr/lib/dmz/installer-shell'", dmzd-0, 2026-11-23).
func TestInstaller_RSEC44_ShellIsListedInEtcShells(t *testing.T) {
	for _, tc := range []struct{ name, before string }{
		{"stock file", "# Pathnames of valid login shells.\n/bin/sh\n/bin/bash\n/usr/bin/bash\n"},
		{"no final newline", "/bin/sh\n/bin/bash"},
		{"no file", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			p := filepath.Join(root, "etc/shells")
			if tc.before != "" {
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				_ = os.WriteFile(p, []byte(tc.before), 0o644)
			}
			for i := 0; i < 2; i++ { // a second enable refreshes and adds nothing
				if rc, _, errb, _ := runIt(t, root, "", "installer", "enable"); rc != 0 {
					t.Fatalf("enable %d: %s", i, errb)
				}
			}
			b, _ := os.ReadFile(p)
			if n := strings.Count(string(b), InstallerShell+"\n"); n != 1 {
				t.Fatalf("%s listed %d times:\n%s", InstallerShell, n, b)
			}
			for _, l := range strings.Fields(tc.before) {
				if strings.HasPrefix(l, "/") && !strings.Contains(string(b), l+"\n") {
					t.Errorf("%s was lost:\n%s", l, b)
				}
			}
			if rc, _, errb, _ := runIt(t, root, "", "installer", "disable"); rc != 0 {
				t.Fatalf("disable: %s", errb)
			}
			b, _ = os.ReadFile(p)
			if strings.Contains(string(b), InstallerShell) {
				t.Errorf("disable left the shell listed:\n%s", b)
			}
			if tc.before != "" && strings.TrimRight(string(b), "\n") != strings.TrimRight(tc.before, "\n") {
				t.Errorf("disable changed the other lines:\n%q\nwant\n%q", b, tc.before)
			}
		})
	}
}

// R-SEC-44, report-109: a group "installer" left without its user (rig 1b run 1358) made `useradd installer` refuse, and provisioning never came on
// after the takeover. The account joins the leftover group as its primary group; without such a group useradd runs as before.
func TestInstaller_RSEC44_EnableJoinsALeftoverGroup(t *testing.T) {
	for _, tc := range []struct {
		name, group, want string
	}{
		{"leftover group", "installer:x:1001:\n", "useradd -m -s " + InstallerShell + " -g installer installer"},
		{"no such group", "wheel:x:998:\n", "useradd -m -s " + InstallerShell + " installer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			p := filepath.Join(root, "etc/group")
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte("root:x:0:\n"+tc.group), 0o644); err != nil {
				t.Fatal(err)
			}
			rc, _, errb, run := runIt(t, root, "", "installer", "enable", "--for", "2d")
			if rc != 0 {
				t.Fatalf("%d %s", rc, errb)
			}
			if got := run.Ran("useradd"); len(got) != 1 || !strings.HasPrefix(got[0], tc.want) || strings.TrimSpace(got[0]) != tc.want {
				t.Errorf("useradd ran as %q, want %q", got, tc.want)
			}
		})
	}
}
