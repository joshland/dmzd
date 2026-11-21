// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-60: the profile script prints the MOTD only on a local console; the PKGBUILD installs it into dmzd-tools.
func TestMotdProfile_RCLI60_ConsoleOnly(t *testing.T) {
	script, err := filepath.Abs("arch/dmz-motd.sh")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/dev/tty[0-9]*", "/dev/console", "SSH_CONNECTION", "dmzctl motd", "*i*)"} {
		if !strings.Contains(string(src), want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	pkg, _ := os.ReadFile("arch/PKGBUILD")
	if !strings.Contains(string(pkg), `packaging/arch/dmz-motd.sh "$pkgdir/etc/profile.d/dmz-motd.sh"`) {
		t.Error("the PKGBUILD does not install /etc/profile.d/dmz-motd.sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "dmzctl"), []byte("#!/bin/sh\necho MOTD-RAN\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  []string
	}{
		{"over ssh", []string{"SSH_CONNECTION=1.2.3.4 5 6.7.8.9 22"}},
		{"no tty (not a console)", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-i", "-c", ". "+script)
			cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin"}, tc.env...)
			out, _ := cmd.CombinedOutput()
			if strings.Contains(string(out), "MOTD-RAN") {
				t.Errorf("the MOTD ran where it must not: %s", out)
			}
		})
	}
}
