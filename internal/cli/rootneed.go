// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// RootNeed is what a command needs of the user it runs as (R-CLI-89). A command declares it in its Spec; a subcommand that declares nothing
// has its parent's.
type RootNeed int

const (
	// RootInherit is the zero value: the parent's need.
	RootInherit RootNeed = iota
	// RootNone: the command never needs root (help, completion, files the user names).
	RootNone
	// RootConfig: the command reads only the configuration (or the file it is given) and needs root only when that file cannot be read.
	RootConfig
	// RootPartial: the command runs without root and shows what it can, saying that the view is partial (`status`, Q-CLI-19 open point 11).
	RootPartial
	// RootYes: the command changes the system or reads root-only state; without root it stops before doing anything.
	RootYes
)

func (r RootNeed) String() string {
	switch r {
	case RootNone:
		return "none"
	case RootConfig:
		return "config"
	case RootPartial:
		return "partial"
	case RootYes:
		return "yes"
	}
	return "inherit"
}

// EffectiveRoot is the need of the command at path below root (path without the program name) for the parsed arguments a (nil: the static
// declaration only): the last declaration on the way down wins, a RootFn before the Root of the same Spec.
func EffectiveRoot(root *Spec, path []string, a *Args) RootNeed {
	need := declared(root, a)
	cur := root
	for _, name := range path {
		var next *Spec
		for _, s := range cur.Subs {
			if s.Name == name {
				next = s
			}
		}
		if next == nil {
			break
		}
		if d := declared(next, a); d != RootInherit {
			need = d
		}
		cur = next
	}
	return need
}

func declared(s *Spec, a *Args) RootNeed {
	if s.RootFn != nil && a != nil {
		if d := s.RootFn(a); d != RootInherit {
			return d
		}
	}
	return s.Root
}

// checkRoot applies the root rule (R-CLI-89) to the command about to run. It returns false when the command must not run (the message is
// printed). It does nothing when the context does not know its user (tests), when the user is root, or under $DMZ_ROOT (a scratch root
// for tests and dry runs, where the paths are the caller's own).
func checkRoot(c *Ctx, root *Spec, a *Args, argv []string) bool {
	if c.Euid == nil || c.Euid() == 0 || c.Root() != "" {
		return true
	}
	path := a.Path
	if len(path) > 0 {
		path = path[1:]
	}
	name := strings.Join(a.Path, " ")
	again := "sudo " + c.Prog
	if len(argv) > 0 {
		again += " " + shellJoin(argv)
	}
	switch EffectiveRoot(root, path, a) {
	case RootYes:
		fmt.Fprintf(c.Stderr, "%s needs root: run %s\n", name, again)
		return false
	case RootConfig:
		file := a.Str("file")
		if file == "" {
			file = c.ConfigPath(a)
		}
		f, err := os.Open(file)
		if err == nil {
			f.Close()
		} else if errors.Is(err, fs.ErrPermission) {
			fmt.Fprintf(c.Stderr, "%s needs root to read %s: run %s\n", name, file, again)
			return false
		}
	case RootPartial:
		fmt.Fprintf(c.Stderr, "%s: not run as root, so this is a partial view (what needs root says so): run %s for all of it\n", name, again)
	}
	return true
}

// shellJoin quotes the words that a shell would split or expand, so that the printed command can be pasted back.
func shellJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, w := range argv {
		if w == "" || strings.ContainsAny(w, " \t\n'\"\\$`*?[]{}()<>|&;!#~") {
			w = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
		}
		out[i] = w
	}
	return strings.Join(out, " ")
}
