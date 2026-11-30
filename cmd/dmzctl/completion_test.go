// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os/exec"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// walk lists every command path of the tree.
func walk(s *cli.Spec, prefix string, out *[]string) {
	for _, c := range s.Subs {
		p := strings.TrimSpace(prefix + " " + c.Name)
		*out = append(*out, p)
		walk(c, p, out)
	}
}

// R-CLI-69: the script of the real tree holds the commands named by the owner's examples, and every command registered in the tree.
func TestCompletion_RCLI69_RealTreeIsComplete(t *testing.T) {
	root := cli.Root("dmzctl")
	script := cli.BashCompletion(root, "dmzctl")
	for _, want := range []string{"'host/takeover'", "'emergency/listen-on'", "--address", "--host", "--config", "advanced bootstrap dr emergency", "completion"} {
		if !strings.Contains(script, want) {
			t.Errorf("the dmzctl script lacks %q", want)
		}
	}
	var paths []string
	walk(root, "", &paths)
	if len(paths) < 40 {
		t.Fatalf("only %d commands in the tree: the registrations are missing", len(paths))
	}
	for _, p := range paths {
		parts := strings.Split(p, " ")
		parent := strings.Join(parts[:len(parts)-1], "/")
		name := parts[len(parts)-1]
		line := "    '" + parent + "') echo '"
		i := strings.Index(script, line)
		if i < 0 || !strings.Contains(script[i:i+strings.Index(script[i:], "\n")], name) {
			t.Errorf("command %q is missing from the script", p)
		}
	}
}

// R-CLI-69: a real completion in bash against the real tree (skipped without bash).
func TestCompletion_RCLI69_Simulation(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	script := cli.BashCompletion(cli.Root("dmzctl"), "dmzctl")
	for _, tc := range []struct {
		words []string
		want  string
	}{
		{[]string{"host", "ta"}, "takeover"},
		{[]string{"emergency", "listen"}, "listen-on"},
		{[]string{"emergency", "listen-on", "--add"}, "--address"},
		{[]string{"help", ""}, "bootstrap"},
		{[]string{"help", "adv"}, "advanced"}, // R-CLI-90
		{[]string{"help", "--a"}, "--all"},
		{[]string{"--host", "x", "app"}, "apply"},
	} {
		cw := "'dmzctl'"
		for _, w := range tc.words {
			cw += " '" + w + "'"
		}
		drv := "source <(cat); COMP_WORDS=(" + cw + "); COMP_CWORD=" + string(rune('0'+len(tc.words))) + "; _dmzctl; echo \"${COMPREPLY[@]}\""
		cmd := exec.Command("bash", "--norc", "--noprofile", "-c", drv)
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", tc.words, err, out)
		}
		if !strings.Contains(" "+strings.TrimSpace(string(out))+" ", " "+tc.want+" ") {
			t.Errorf("%v: got %q, want %q", tc.words, strings.TrimSpace(string(out)), tc.want)
		}
	}
}
