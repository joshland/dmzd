// SPDX-License-Identifier: GPL-2.0-only

package clicomplete

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func synthetic() *Node {
	return &Node{
		Opts: []Opt{{Names: []string{"-c", "--config"}, Value: true, File: true}, {Names: []string{"--verbose"}}},
		Subs: []*Node{
			{Name: "host", Subs: []*Node{
				{Name: "takeover", Opts: []Opt{{Names: []string{"--iface"}, Value: true}, {Names: []string{"--mode"}, Value: true, Choices: []string{"fast", "slow"}}}},
				{Name: "check"},
			}},
			{Name: "help", ArgVals: []string{"bootstrap", "dr"}},
			{Name: "validate", ArgFile: true},
		},
	}
}

// Sim runs the generated script of prog in bash and returns the COMPREPLY for the words (the last one is the word being completed). withBC
// says whether bash-completion's _init_completion exists: when false the function is absent and the script must use its fallback.
func sim(t *testing.T, script, prog string, withBC bool, words ...string) []string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed: the completion simulation is skipped")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s.bash"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	stub := ""
	if withBC {
		// a minimal _init_completion as bash-completion defines it: it sets cur, prev, words and cword from COMP_WORDS
		stub = `_init_completion() { cur=${COMP_WORDS[COMP_CWORD]}; prev=; [ $COMP_CWORD -gt 0 ] && prev=${COMP_WORDS[COMP_CWORD-1]}; words=("${COMP_WORDS[@]}"); cword=$COMP_CWORD; }
`
	}
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = "'" + w + "'"
	}
	drv := stub + "source " + filepath.Join(dir, "s.bash") + "\n" +
		"cd " + dir + "; : > afile; : > bfile\n" +
		"COMP_WORDS=(" + prog + " " + strings.Join(q, " ") + "); COMP_CWORD=" + itoa(len(words)) + "\n" +
		Ident(prog) + "\nprintf '%s\\n' \"${COMPREPLY[@]}\"\n"
	cmd := exec.Command("bash", "--norc", "--noprofile", "-c", drv)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("bash: %v\n%s\n%s", err, errb.String(), drv)
	}
	return strings.Fields(out.String())
}

func itoa(n int) string { return strconv.Itoa(n) }

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestScript_RCLI69_Synthetic(t *testing.T) {
	s := Script("tool", synthetic())
	for _, want := range []string{"_tool()", "complete -o default -F _tool tool", "'host/takeover'", "--iface", "enum fast slow", "bootstrap dr"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if err := bashSyntax(t, s); err != nil {
		t.Fatal(err)
	}
}

func bashSyntax(t *testing.T, s string) error {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		return &syntaxErr{string(out)}
	}
	return nil
}

type syntaxErr struct{ s string }

func (e *syntaxErr) Error() string { return "bash -n: " + e.s }

func TestComplete_RCLI69_Cases(t *testing.T) {
	script := Script("tool", synthetic())
	tests := []struct {
		name  string
		words []string
		want  []string // each must be present
		not   []string // each must be absent
	}{
		{"top level names", []string{""}, []string{"host", "help", "validate"}, nil},
		{"prefix", []string{"ho"}, []string{"host"}, []string{"help", "validate"}},
		{"nested sub", []string{"host", "ta"}, []string{"takeover"}, []string{"check"}},
		{"flags of the sub", []string{"host", "takeover", "--"}, []string{"--iface", "--mode"}, []string{"--config"}},
		{"root flags", []string{"-"}, []string{"-c", "--config", "--verbose"}, []string{"--iface"}},
		{"enum values", []string{"host", "takeover", "--mode", ""}, []string{"fast", "slow"}, []string{"--iface"}},
		{"enum with =", []string{"host", "takeover", "--mode=s"}, []string{"slow"}, []string{"fast"}},
		{"value flag skipped", []string{"--config", "x", "ho"}, []string{"host"}, nil},
		{"bool flag skipped", []string{"--verbose", "ho"}, []string{"host"}, nil},
		{"topics", []string{"help", ""}, []string{"bootstrap", "dr"}, []string{"host"}},
		{"file option", []string{"-c", "af"}, []string{"afile"}, []string{"bfile"}},
		{"file positional", []string{"validate", "bf"}, []string{"bfile"}, []string{"afile"}},
	}
	for _, withBC := range []bool{true, false} {
		for _, tc := range tests {
			name := tc.name + map[bool]string{true: "/bash-completion", false: "/fallback"}[withBC]
			t.Run(name, func(t *testing.T) {
				got := sim(t, script, "tool", withBC, tc.words...)
				for _, w := range tc.want {
					if !contains(got, w) {
						t.Errorf("%v: %q missing in %v", tc.words, w, got)
					}
				}
				for _, w := range tc.not {
					if contains(got, w) {
						t.Errorf("%v: %q must not be in %v", tc.words, w, got)
					}
				}
			})
		}
	}
}

func TestFromFlagSet_RCLI69(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.Bool("network", false, "")
	fs.String("out", "", "")
	fs.String("listen", "", "")
	got := map[string]Opt{}
	for _, o := range FromFlagSet(fs) {
		got[o.Names[0]] = o
	}
	if got["--network"].Value || !got["--out"].File || got["--listen"].File || !got["--listen"].Value {
		t.Errorf("kinds wrong: %+v", got)
	}
}

func TestCollect_RCLI69_ReadsTheFlagsWhereTheCommandStops(t *testing.T) {
	cmd := func() int {
		fs := flag.NewFlagSet("c", flag.ContinueOnError)
		fs.String("one", "", "")
		if Stop(fs) {
			return 0
		}
		panic("not reached under Collect")
	}
	fss := Collect(func() { cmd() }, func() {})
	if fss[0].Lookup("one") == nil || fss[1].Lookup("one") != nil {
		t.Fatal("Collect did not return each command's own flags")
	}
	if Stop(flag.NewFlagSet("z", flag.ContinueOnError)) {
		t.Fatal("Stop must be false outside Collect")
	}
}
