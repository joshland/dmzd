// SPDX-License-Identifier: GPL-2.0-only

package distro

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-TIME-17, Q-TIME-2: the box's zone is the name after zoneinfo/ in the /etc/localtime link, else Debian's /etc/timezone; nothing else, and
// never a name Go cannot load. Without time.tz it is the TZ; time.tz still wins.
func TestLocalZone_RTIME17_LinkTimezoneFileOrNone(t *testing.T) {
	tests := []struct {
		name    string
		link    string // the /etc/localtime link target; "" for none
		file    string // /etc/timezone; "" for none
		regular bool   // /etc/localtime is a copied file, not a link
		want    string
	}{
		{"an absolute link", "/usr/share/zoneinfo/Europe/Berlin", "", false, "Europe/Berlin"},
		{"a relative link", "../usr/share/zoneinfo/America/Argentina/Buenos_Aires", "", false, "America/Argentina/Buenos_Aires"},
		{"UTC", "/usr/share/zoneinfo/UTC", "", false, "UTC"},
		{"the link wins over the file", "/usr/share/zoneinfo/Asia/Tokyo", "Europe/Berlin\n", false, "Asia/Tokyo"},
		{"a copied file and Debian's /etc/timezone", "", "Europe/Paris\n", true, "Europe/Paris"},
		{"a link outside zoneinfo", "/etc/somewhere", "", false, ""},
		{"no zone it can load", "/usr/share/zoneinfo/Nowhere/City", "", false, ""},
		{"a name with dots", "/usr/share/zoneinfo/../../etc/passwd", "", false, ""},
		{"nothing", "", "", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.link != "" {
				if err := os.Symlink(tc.link, filepath.Join(root, "etc/localtime")); err != nil {
					t.Fatal(err)
				}
			}
			if tc.regular {
				if err := os.WriteFile(filepath.Join(root, "etc/localtime"), []byte("TZif"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(root, "etc/timezone"), []byte(tc.file), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			rp := func(p string) string { return filepath.Join(root, p) }
			if got := LocalZone(rp); got != tc.want {
				t.Fatalf("LocalZone = %q, want %q", got, tc.want)
			}
			m := &model.Model{}
			Attach(m, rp)
			want := tc.want
			if want == "" {
				want = model.DefaultTZ
			}
			if m.TZ() != want {
				t.Errorf("TZ = %q, want %q", m.TZ(), want)
			}
			m.Time = &model.TimeConf{TZ: "CET-1CEST,M3.5.0,M10.5.0/3"}
			if m.TZ() != "CET-1CEST,M3.5.0,M10.5.0/3" {
				t.Errorf("time.tz does not win: %q", m.TZ())
			}
		})
	}
}
