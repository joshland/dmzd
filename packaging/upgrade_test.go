// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// stubSystemctl puts a systemctl on PATH that appends its arguments to a log, and returns the PATH and the log's path.
func stubSystemctl(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	stub := "#!/bin/sh\necho \"$*\" >> " + log + "\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir + ":/usr/bin:/bin", log
}

// runScript runs a package script with systemd "running" (its /run/systemd/system test pointed at a directory that exists) and the stub
// systemctl, and returns the systemctl calls it made.
func runScript(t *testing.T, script string, args ...string) string {
	t.Helper()
	path, log := stubSystemctl(t)
	running := t.TempDir()
	script = strings.ReplaceAll(script, "/run/systemd/system", running)
	f := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(f, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", append([]string{f}, args...)...)
	cmd.Env = []string{"PATH=" + path}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, _ := os.ReadFile(log)
	return string(b)
}

// R-APPLY-65 (report-162): an upgrade of the dmzd package restarts a running daemon on every family, after systemd has reloaded the units; a
// first install starts nothing. Debian and Arch are run with a stub systemctl; the RPM %post is read (rpm's scriptlet macros are not shell).
func TestUpgrade_RAPPLY65_EveryPackageRestartsARunningDaemon(t *testing.T) {
	deb, err := os.ReadFile("debian/dmzd.postinst")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		args    []string
		restart bool
	}{
		{"debian first install", []string{"configure", ""}, false},
		{"debian upgrade", []string{"configure", "2.5.10"}, true},
		{"debian reconfigure of another action", []string{"abort-upgrade", "2.5.10"}, false},
	} {
		calls := runScript(t, string(deb), c.args...)
		got := strings.Contains(calls, "try-restart dmzd.service")
		if got != c.restart {
			t.Errorf("%s: try-restart dmzd.service = %v, want %v (calls: %q)", c.name, got, c.restart, calls)
		}
		if got && strings.Index(calls, "daemon-reload") > strings.Index(calls, "try-restart") {
			t.Errorf("%s: the restart comes before the daemon-reload (calls: %q)", c.name, calls)
		}
		if regexp.MustCompile(`(?m)^(start|enable|restart) `).MatchString(calls) {
			t.Errorf("%s: the package starts or enables something (calls: %q)", c.name, calls)
		}
	}

	arch, err := os.ReadFile("arch/dmzd.install")
	if err != nil {
		t.Fatal(err)
	}
	// only the systemd part of post_upgrade is exercised: the secrets migration calls dmzctl, which is not on the test's PATH and is guarded
	up := runScript(t, string(arch)+"\npost_upgrade\n")
	if !strings.Contains(up, "daemon-reload") || !strings.Contains(up, "try-restart dmzd.service") || strings.Index(up, "daemon-reload") > strings.Index(up, "try-restart") {
		t.Errorf("arch post_upgrade: want daemon-reload then try-restart dmzd.service, got %q", up)
	}

	rpm, err := os.ReadFile("rpm/dmzd.spec")
	if err != nil {
		t.Fatal(err)
	}
	post := regexp.MustCompile(`(?s)\n%post\n(.*?)\n%`).FindStringSubmatch(string(rpm))
	if post == nil {
		t.Fatalf("rpm: no %%post section")
	}
	upgrade := regexp.MustCompile(`(?s)if \[ "\$1" -ge 2 \]; then(.*?)\nelse`).FindStringSubmatch(post[1])
	if upgrade == nil || !strings.Contains(upgrade[1], "systemctl try-restart dmzd.service") {
		t.Errorf("rpm %%post: no try-restart dmzd.service in the upgrade branch ($1 >= 2)")
	}
	if !strings.Contains(post[1][:strings.Index(post[1], "-ge 2")], "systemctl daemon-reload") {
		t.Errorf("rpm %%post: no daemon-reload before the upgrade branch")
	}
}
