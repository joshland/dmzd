// SPDX-License-Identifier: GPL-2.0-only

package banner

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// R-CLI-51: the label is "<tool> <version>" on stderr, only when a person is looking (a terminal) unless DMZD_BANNER=always; --quiet and DMZD_QUIET switch it off;
// --quiet is removed from the arguments wherever it stands before a lone "--" and is never passed on.
func TestApply_RCLI51_LabelAndQuiet(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		tty      bool
		env      map[string]string
		wantRest []string
		wantOut  string
	}{
		{"terminal", []string{"status"}, true, nil, []string{"status"}, "dmzctl 9.9.9\n"},
		{"no arguments", nil, true, nil, nil, "dmzctl 9.9.9\n"},
		{"piped: nothing", []string{"status"}, false, nil, []string{"status"}, ""},
		{"piped but forced", []string{"status"}, false, map[string]string{"DMZD_BANNER": "always"}, []string{"status"}, "dmzctl 9.9.9\n"},
		{"quiet first", []string{"--quiet", "status"}, true, nil, []string{"status"}, ""},
		{"quiet last", []string{"status", "--json", "--quiet"}, true, nil, []string{"status", "--json"}, ""},
		{"quiet twice", []string{"--quiet", "x", "--quiet"}, true, nil, []string{"x"}, ""},
		{"quiet forced beats always", []string{"--quiet"}, false, map[string]string{"DMZD_BANNER": "always"}, nil, ""},
		{"env quiet", []string{"status"}, true, map[string]string{"DMZD_QUIET": "1"}, []string{"status"}, ""},
		{"env quiet zero is not quiet", []string{"status"}, true, map[string]string{"DMZD_QUIET": "0"}, []string{"status"}, "dmzctl 9.9.9\n"},
		{"after -- it is an argument", []string{"run", "--", "--quiet"}, true, nil, []string{"run", "--", "--quiet"}, "dmzctl 9.9.9\n"},
		{"version prints it already", []string{"--version"}, true, nil, []string{"--version"}, ""},
		{"version word", []string{"version"}, true, nil, []string{"version"}, ""},
		{"help", []string{"--help"}, true, nil, []string{"--help"}, "dmzctl 9.9.9\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			rest := apply("dmzctl", "9.9.9", tc.args, &out, tc.tty, env(tc.env))
			if !reflect.DeepEqual(rest, tc.wantRest) && !(len(rest) == 0 && len(tc.wantRest) == 0) {
				t.Errorf("rest = %q, want %q", rest, tc.wantRest)
			}
			if out.String() != tc.wantOut {
				t.Errorf("label = %q, want %q", out.String(), tc.wantOut)
			}
		})
	}
}

// R-CLI-51: every program of cmd/ starts with the label (a new command that forgets it fails here).
func TestEveryCommand_RCLI51_CallsTheLabel(t *testing.T) {
	dirs, err := filepath.Glob("../../cmd/*/main.go")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no commands found: %v", err)
	}
	for _, f := range dirs {
		name := filepath.Base(filepath.Dir(f))
		if name == "dmzd-migrate-wasm" { // runs in a browser page, not a command line
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `banner.Main("`+name+`")`) {
			t.Errorf("%s does not call banner.Main(%q)", f, name)
		}
	}
}

// R-CLI-51: a real program prints the label first on stderr when forced, and not with --quiet.
func TestProgram_RCLI51_Label(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	bin := filepath.Join(t.TempDir(), "dmzd-witness")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/dmzd-witness").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(args ...string) string {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "DMZD_BANNER=always")
		var e bytes.Buffer
		cmd.Stderr = &e
		_ = cmd.Run()
		return e.String()
	}
	if got := run(); !strings.HasPrefix(got, "dmzd-witness ") {
		t.Errorf("stderr = %q, want the label first", got)
	}
	if got := run("--quiet"); strings.Contains(got, "dmzd-witness 1.") {
		t.Errorf("--quiet still printed the label: %q", got)
	}
	if got := run("--quiet"); !strings.Contains(got, "usage: dmzd-witness") {
		t.Errorf("--quiet reached the program as an argument or hid its own message: %q", got)
	}
}
