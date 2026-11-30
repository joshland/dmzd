// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
)

// BashCompletion returns the bash completion script of the command tree rooted at root (R-CLI-69). It is built from the live Spec, so a command
// or option added to the tree is in the script without further work: names, subcommands to any depth, options with their value kinds, enum
// choices (an option's Choices, a positional's Choices) and file options. Hidden options are left out.
func BashCompletion(root *Spec, prog string) string {
	return clicomplete.Script(prog, specNode(root))
}

func specNode(s *Spec) *clicomplete.Node {
	n := &clicomplete.Node{Name: s.Name}
	for _, f := range s.Flags {
		if f.Hidden {
			continue
		}
		o := clicomplete.Opt{Names: f.Names, Value: f.Kind != Bool, Choices: f.Choices}
		if f.Kind == String || f.Kind == Append {
			o.File = len(f.Choices) == 0 && (f.Metavar == "FILE" || f.Metavar == "DIR" || f.Metavar == "PATH")
		}
		n.Opts = append(n.Opts, o)
	}
	for _, a := range s.Args {
		n.ArgVals = append(append(n.ArgVals, a.Choices...), a.Complete...)
		if a.CompleteCmd != "" {
			n.ArgCmd = a.CompleteCmd
		}
		if a.Name == "file" || a.Name == "path" {
			n.ArgFile = true
		}
	}
	for _, c := range s.Subs {
		n.Subs = append(n.Subs, specNode(c))
	}
	return n
}

// AddCompletion appends the `completion bash` command to root, so that `source <(prog completion bash)` works (R-CLI-69). It returns root.
func AddCompletion(root *Spec) *Spec {
	root.Subs = append(root.Subs, &Spec{
		Name: "completion", Root: RootNone, Help: "print the shell completion script (bash)",
		Desc: "Prints a bash completion script for " + root.Name + " on stdout: source <(" + root.Name + " completion bash). The packages install it under /usr/share/bash-completion/completions.",
		Args: []*Arg{{Name: "shell", N: One, Choices: []string{"bash"}, Help: "bash"}},
		Run: func(c *Ctx, a *Args) int {
			fmt.Fprint(c.Stdout, BashCompletion(root, root.Name))
			return 0
		},
	})
	return root
}
