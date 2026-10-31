// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"strings"
	"testing"
)

// R-SEC-12. TestSEC_RSEC12_Safe: network-derived text loses every non-printable character: \xNN below 256, \uNNNN above.
func TestSEC_RSEC12_Safe(t *testing.T) {
	tests := []struct{ in, want string }{
		{"a\x1b[2Jb", `a\x1b[2Jb`},
		{"x\x07\r\n", `x\x07\x0d\x0a`},
		{"café ok", "café ok"},
		{"a\u202eb", "a\\u202eb"}, // right-to-left override
		{"del\x7f", `del\x7f`},
		{"c1\u009b", "c1\\x9b"},
	}
	for _, tc := range tests {
		if got := Safe(tc.in); got != tc.want {
			t.Errorf("Safe(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// R-SEC-12. TestSEC_RSEC12_TableHasNoEscape: a table cell with a terminal escape is rendered escaped.
func TestSEC_RSEC12_TableHasNoEscape(t *testing.T) {
	out := Table([][]string{{"IP", "HOSTNAME"}, {"10.0.0.5", "\x1b]52;c;ZXZpbA==\x07evil"}})
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("raw control characters in %q", out)
	}
	if !strings.Contains(out, `\x1b]52`) {
		t.Errorf("escape not shown: %q", out)
	}
}
