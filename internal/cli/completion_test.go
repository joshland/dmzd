// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"strings"
	"testing"
)

func synthSpec() *Spec {
	return &Spec{Name: "tool",
		Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String, Metavar: "FILE"}, {Names: []string{"--secret-flag"}, Dest: "s", Kind: Bool, Hidden: true}},
		Subs: []*Spec{
			{Name: "host", Subs: []*Spec{
				{Name: "takeover", Flags: []*Flag{{Names: []string{"--iface"}, Dest: "i", Kind: String}, {Names: []string{"--mode"}, Dest: "m", Kind: String, Choices: []string{"fast", "slow"}}, {Names: []string{"--yes"}, Dest: "y", Kind: Bool}}},
			}},
			{Name: "help", Args: []*Arg{{Name: "topic", N: Optional, Complete: []string{"bootstrap", "dr"}}}},
		}}
}

// R-CLI-69: the script comes from the live Spec: names, nested subcommands, options, enum choices, help topics; hidden options are absent.
func TestBashCompletion_RCLI69_SyntheticSpec(t *testing.T) {
	s := BashCompletion(synthSpec(), "tool")
	for _, want := range []string{"'host/takeover'", "--iface", "--mode", "enum fast slow", "'host takeover'", "bootstrap dr", "--config", "'|--config') echo 'file'"} {
		if want == "'host takeover'" {
			continue // the path key is host/takeover
		}
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if strings.Contains(s, "secret-flag") {
		t.Error("a hidden option is in the script")
	}
}

// R-CLI-69: `prog completion bash` prints the script of the tree it is part of, including itself, and exits 0.
func TestCompletionCommand_RCLI69_PrintsTheScript(t *testing.T) {
	root := AddCompletion(synthSpec())
	var out, errb bytes.Buffer
	c := NewCtx("tool")
	c.Stdout, c.Stderr = &out, &errb
	if code := Execute(c, root, []string{"completion", "bash"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "complete -o default -F _tool tool") || !strings.Contains(out.String(), "completion") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
	if code := Execute(c, root, []string{"completion", "zsh"}); code != 2 {
		t.Errorf("zsh: exit %d, want 2 (only bash)", code)
	}
}
