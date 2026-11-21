// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func passwdWith(t *testing.T, names ...string) string {
	t.Helper()
	root := t.TempDir()
	s := "root:x:0:0::/root:/bin/bash\n"
	for _, n := range names {
		s += n + ":x:1000:1000::/home/" + n + ":/bin/sh\n"
	}
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// R-DOC-7, R-SEC-44: the installer account is critical, the probe login a warning, neither a row.
func TestDoctor_RDOC7_InstallerCriticalProbeWarn(t *testing.T) {
	cases := []struct {
		name  string
		users []string
		want  []Level
	}{
		{"none", nil, nil},
		{"installer", []string{"installer"}, []Level{Defect}},
		{"probe", []string{"probe"}, []Level{Warn}},
		{"both", []string{"installer", "probe"}, []Level{Defect, Warn}},
		{"a look-alike name", []string{"installer2", "myprobe"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := checkAccounts(passwdWith(t, tc.users...))
			if len(fs) != len(tc.want) {
				t.Fatalf("%+v", fs)
			}
			for i, f := range fs {
				if f.Level != tc.want[i] {
					t.Errorf("%d: level %v", i, f.Level)
				}
				if f.Level == Defect && !strings.HasPrefix(f.Text, "CRITICAL:") {
					t.Errorf("text %q", f.Text)
				}
			}
		})
	}
}

// A bare box has no valid config, and the installer account lives there: Diagnose must still report it.
func TestDoctor_RDOC7_InstallerReportedOnABoxWithoutConfig(t *testing.T) {
	root := passwdWith(t, "installer")
	fs := Diagnose(Env{Root: root, ConfigPath: filepath.Join(root, "etc/dmz/gateway.yml")})
	for _, f := range fs {
		if f.Check == "account.installer" && f.Level == Defect && strings.HasPrefix(f.Text, "CRITICAL:") {
			return
		}
	}
	t.Fatalf("no critical installer row: %+v", fs)
}
