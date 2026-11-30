// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

// R-DOC-11: the coloured report without its escape codes is the plain report byte for byte, and the plain report is the layout of before.
func TestText_RDOC11_AlignmentUnchanged(t *testing.T) {
	fs := []Finding{
		{Check: "config", Level: OK, Text: "valid"},
		{Check: "ha.replication", Level: Warn, Text: "the standby holds fewer flows"},
		{Check: "wan.lease", Level: Defect, Alert: "AL-WAN-2", Text: "no lease"},
	}
	plain := "dmzctl doctor " + version.Version + "\n" +
		"  ok      config             valid\n" +
		"  warn    ha.replication     the standby holds fewer flows\n" +
		"  DEFECT  wan.lease          [AL-WAN-2] no lease\n" +
		"\n1 ok, 1 warning, 1 defect\n"
	if got := Text(fs, false); got != plain {
		t.Errorf("plain report:\n%q\nwant\n%q", got, plain)
	}
	painted := Text(fs, true)
	if got := ansi.ReplaceAllString(painted, ""); got != plain {
		t.Errorf("painted report without escapes:\n%q\nwant\n%q", got, plain)
	}
	for _, want := range []string{
		"  \x1b[30;42mok\x1b[0m      config ",
		"  \x1b[30;43mwarn\x1b[0m    ha.replication ",
		"  \x1b[1;37;41mDEFECT\x1b[0m  wan.lease ",
		"\x1b[30;42m1 ok\x1b[0m, \x1b[30;43m1 warning\x1b[0m, \x1b[1;37;41m1 defect\x1b[0m\n",
	} {
		if !strings.Contains(painted, want) {
			t.Errorf("painted report lacks %q:\n%q", want, painted)
		}
	}
	// a zero count stays plain: only what needs attention is painted
	if got := Text(fs[:1], true); !strings.HasSuffix(got, "\x1b[30;42m1 ok\x1b[0m, 0 warnings, 0 defects\n") {
		t.Errorf("zero counts painted: %q", got)
	}
}

// R-DOC-11: `dmzctl doctor` paints by --color, the environment and the terminal; --json is never painted. The scratch DMZ_ROOT has no config, so the
// doctor stops at the config defect and touches nothing else.
func TestDoctor_RDOC11_ColorFlagAndEnvironment(t *testing.T) {
	old := cli.StdoutIsTerminal
	t.Cleanup(func() { cli.StdoutIsTerminal = old })
	root := t.TempDir()
	cases := []struct {
		name    string
		args    []string
		env     map[string]string
		tty     bool
		painted bool
	}{
		{"auto at a terminal", nil, map[string]string{"TERM": "xterm"}, true, true},
		{"auto into a pipe", nil, map[string]string{"TERM": "xterm"}, false, false},
		{"auto with NO_COLOR", nil, map[string]string{"TERM": "xterm", "NO_COLOR": "1"}, true, false},
		{"auto with TERM=dumb", nil, map[string]string{"TERM": "dumb"}, true, false},
		{"never at a terminal", []string{"--color", "never"}, map[string]string{"TERM": "xterm"}, true, false},
		{"always into a pipe", []string{"--color=always"}, map[string]string{}, false, true},
		{"json is never painted", []string{"--json", "--color", "always"}, map[string]string{"TERM": "xterm"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli.StdoutIsTerminal = func(*cli.Ctx) bool { return tc.tty }
			vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": root + "/etc/dmz/gateway.yml"}
			for k, v := range tc.env {
				vars[k] = v
			}
			var out, errb bytes.Buffer
			c := &cli.Ctx{Prog: "dmzctl", Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] },
				Now: time.Now, Ctx: context.Background()}
			if code := cli.Execute(c, cli.Root("dmzctl"), append([]string{"doctor", "--no-probe"}, tc.args...)); code != 2 {
				t.Fatalf("exit %d (want 2, the config defect); stderr %s", code, errb.String())
			}
			if got := strings.Contains(out.String(), "\x1b["); got != tc.painted {
				t.Errorf("painted %v, want %v:\n%q", got, tc.painted, out.String())
			}
			if !strings.Contains(ansi.ReplaceAllString(out.String(), ""), "config") {
				t.Errorf("no config finding:\n%s", out.String())
			}
		})
	}
}

// R-DOC-11: a --color value that is not a choice is a usage error.
func TestDoctor_RDOC11_ColorChoices(t *testing.T) {
	var out, errb bytes.Buffer
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &out, Stderr: &errb, Env: func(string) string { return "" }, Now: time.Now, Ctx: context.Background()}
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"doctor", "--color", "sometimes"}); code != 2 || !strings.Contains(errb.String(), "invalid choice") {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
}
