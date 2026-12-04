// SPDX-License-Identifier: GPL-2.0-only

package main

import "testing"

// R-CLI-100. TestPath_RCLI100_StandardDirectoriesAreAppended: a dmzctl started with an empty or short PATH still finds the tools it runs; what the caller set
// keeps its place and is not repeated.
func TestPath_RCLI100_StandardDirectoriesAreAppended(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		{"/usr/bin", "/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/bin"},
		{"/opt/x/bin:/usr/bin:", "/opt/x/bin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/bin"},
		{"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
	} {
		if got := withStandardPath(tc.in); got != tc.want {
			t.Errorf("withStandardPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
