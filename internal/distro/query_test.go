// SPDX-License-Identifier: GPL-2.0-only

package distro

import "testing"

// R-APPLY-43: which exits of the query are a result. pacman -T says 127 for "something missing"; rpm -q exits with the number of names it did not find
// (found on the Fedora 45 bed: five missing is exit 5) and says nothing on stderr, while a broken rpm database does.
func TestQueryOK_RAPPLY43(t *testing.T) {
	for _, tc := range []struct {
		name   string
		f      *Family
		code   int
		stderr string
		want   bool
	}{
		{"pacman nothing missing", Arch, 0, "", true},
		{"pacman missing", Arch, 127, "", true},
		{"pacman failed", Arch, 1, "error: failed to initialize alpm library", false},
		{"rpm nothing missing", Fedora, 0, "", true},
		{"rpm one missing", Fedora, 1, "", true},
		{"rpm five missing", Fedora, 5, "\n", true},
		{"rpm database broken", Fedora, 1, "error: cannot open Packages database in /var/lib/rpm", false},
		{"dpkg script lists the missing and exits 0", Debian, 0, "", true},
		{"dpkg script broke", Debian, 2, "sh: syntax error", false},
	} {
		if got := tc.f.PM.QueryOK(tc.code, tc.stderr); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
