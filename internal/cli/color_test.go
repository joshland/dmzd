// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"os"
	"testing"
)

// R-DOC-11: the colour decision from the mode, the environment and the terminal test.
func TestUseColor_RDOC11(t *testing.T) {
	cases := []struct {
		name string
		mode string
		env  map[string]string
		tty  bool
		want bool
	}{
		{"auto, a terminal", "auto", map[string]string{"TERM": "xterm-256color"}, true, true},
		{"auto, empty mode is auto", "", map[string]string{"TERM": "xterm"}, true, true},
		{"auto, not a terminal", "auto", map[string]string{"TERM": "xterm"}, false, false},
		{"auto, NO_COLOR", "auto", map[string]string{"TERM": "xterm", "NO_COLOR": "1"}, true, false},
		{"auto, NO_COLOR empty is unset", "auto", map[string]string{"TERM": "xterm", "NO_COLOR": ""}, true, true},
		{"auto, TERM=dumb", "auto", map[string]string{"TERM": "dumb"}, true, false},
		{"auto, no TERM", "auto", map[string]string{}, true, false},
		{"always, not a terminal", "always", map[string]string{}, false, true},
		{"always beats NO_COLOR", "always", map[string]string{"NO_COLOR": "1", "TERM": "dumb"}, false, true},
		{"never, a terminal", "never", map[string]string{"TERM": "xterm"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := UseColor(tc.mode, func(k string) string { return tc.env[k] }, tc.tty); got != tc.want {
				t.Errorf("UseColor(%q, %v, tty=%v) = %v, want %v", tc.mode, tc.env, tc.tty, got, tc.want)
			}
		})
	}
}

// R-DOC-11: a buffer and a pipe are not terminals.
func TestStdoutIsTerminal_RDOC11_PipeAndBuffer(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for name, out := range map[string]*Ctx{"buffer": {Stdout: &bytes.Buffer{}}, "pipe": {Stdout: w}} {
		if StdoutIsTerminal(out) {
			t.Errorf("%s: reported as a terminal", name)
		}
	}
}

// R-DOC-11: the label is wrapped in its tone and reset; off, the text is unchanged.
func TestPaint_RDOC11(t *testing.T) {
	cases := []struct {
		on   bool
		tone Tone
		in   string
		want string
	}{
		{true, Good, "ok", "\x1b[30;42mok\x1b[0m"},
		{true, Caution, "warn", "\x1b[30;43mwarn\x1b[0m"},
		{true, Bad, "DEFECT", "\x1b[1;37;41mDEFECT\x1b[0m"},
		{false, Bad, "DEFECT", "DEFECT"},
		{true, Good, "", ""},
	}
	for _, tc := range cases {
		if got := Paint(tc.on, tc.tone, tc.in); got != tc.want {
			t.Errorf("Paint(%v, %d, %q) = %q, want %q", tc.on, tc.tone, tc.in, got, tc.want)
		}
	}
}
