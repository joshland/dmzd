// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestUpgrade_RMIG28_EveryPackageMigratesTheConfiguration (Q-CFG-19): an upgrade of the dmzd package runs `dmzctl migrate upgrade --auto` (the
// automatic schema steps) before it restarts the daemon, on every family; a first install does not. Debian and Arch are run with a stub dmzctl that
// hands its arguments to the stub systemctl, so the order shows; the RPM %post is read.
func TestUpgrade_RMIG28_EveryPackageMigratesTheConfiguration(t *testing.T) {
	stubbed := func(script string) string {
		dir := t.TempDir()
		ctl := filepath.Join(dir, "dmzctl")
		if err := os.WriteFile(ctl, []byte("#!/bin/sh\nexec systemctl dmzctl \"$@\"\n"), 0o755); err != nil { // the stub systemctl logs it, in order
			t.Fatal(err)
		}
		return strings.ReplaceAll(script, "/usr/bin/dmzctl", ctl)
	}
	run := func(script string, args ...string) string { return runScript(t, stubbed(script), args...) }
	order := func(name, calls string) {
		m, r := strings.Index(calls, "dmzctl migrate upgrade --auto"), strings.Index(calls, "try-restart dmzd.service")
		if m < 0 || r < 0 || m > r {
			t.Errorf("%s: want `dmzctl migrate upgrade --auto` before the restart, got %q", name, calls)
		}
	}
	deb, err := os.ReadFile("debian/dmzd.postinst")
	if err != nil {
		t.Fatal(err)
	}
	order("debian upgrade", run(string(deb), "configure", "2.5.36"))
	if c := run(string(deb), "configure", ""); strings.Contains(c, "migrate upgrade") {
		t.Errorf("debian first install: no migration, got %q", c)
	}
	arch, err := os.ReadFile("arch/dmzd.install")
	if err != nil {
		t.Fatal(err)
	}
	order("arch post_upgrade", run(string(arch)+"\npost_upgrade\n"))
	if c := run(string(arch) + "\npost_install >/dev/null\n"); strings.Contains(c, "migrate upgrade") {
		t.Errorf("arch post_install: no migration, got %q", c)
	}
	rpm, err := os.ReadFile("rpm/dmzd.spec")
	if err != nil {
		t.Fatal(err)
	}
	post := regexp.MustCompile(`(?s)\n%post\n(.*?)\n%`).FindStringSubmatch(string(rpm))
	if post == nil {
		t.Fatal("rpm: no post section")
	}
	up := post[1][strings.Index(post[1], `if [ "$1" -ge 2 ]; then`):]
	if m, r := strings.Index(up, "/usr/bin/dmzctl migrate upgrade --auto"), strings.Index(up, "try-restart dmzd.service"); m < 0 || r < 0 || m > r {
		t.Errorf("rpm %%post: the migration comes in the upgrade branch before the restart:\n%s", up)
	}
}
