// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"fmt"
	"strings"
)

// unknownError is a command or option name that does not exist (R-CLI-88): one line with the near matches, one line that says where the list
// is, exit 2. Never the whole list of names.
type unknownError struct {
	path    []string // the command it was given to
	kind    string   // "command" or "option"
	tok     string
	suggest []string
	more    string // where the list is
}

func (e *unknownError) Error() string { return e.kind + " " + e.tok }

func (e *unknownError) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: unknown %s %q.", strings.Join(e.path, " "), e.kind, e.tok)
	if len(e.suggest) > 0 {
		q := make([]string, len(e.suggest))
		for i, s := range e.suggest {
			q[i] = fmt.Sprintf("%q", s)
		}
		alt := q[len(q)-1]
		if len(q) > 1 {
			alt = strings.Join(q[:len(q)-1], ", ") + " or " + alt
		}
		b.WriteString(" Did you mean " + alt + "?")
	}
	b.WriteString("\n" + e.more + "\n")
	return b.String()
}

// maxSuggestions is how many near matches an unknown name gets at most.
const maxSuggestions = 3

// suggest returns the names closest to tok (R-CLI-88): the edit distance (insert, delete, change, swap of two neighbours) is at most 2, or 1 for
// a word of three letters or fewer, so that nonsense gets no suggestion; a word that starts exactly one name is that name. The closest come
// first, at most maxSuggestions, in the order of names among equals.
func suggest(tok string, names []string) []string {
	limit := 2
	if len([]rune(tok)) <= 3 {
		limit = 1
	}
	best := limit + 1
	var out []string
	var prefixed []string
	for _, n := range names {
		if len(tok) >= 2 && strings.HasPrefix(n, tok) {
			prefixed = append(prefixed, n)
		}
		d := distance(tok, n)
		switch {
		case d > limit:
		case d < best:
			best, out = d, []string{n}
		case d == best:
			out = append(out, n)
		}
	}
	if len(out) == 0 && len(prefixed) == 1 {
		out = prefixed
	}
	if len(out) > maxSuggestions {
		out = out[:maxSuggestions]
	}
	return out
}

// distance is the optimal string alignment distance of a and b: insertions, deletions, substitutions and transpositions of two neighbours.
func distance(a, b string) int {
	x, y := []rune(a), []rune(b)
	d := make([][]int, len(x)+1)
	for i := range d {
		d[i] = make([]int, len(y)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(x); i++ {
		for j := 1; j <= len(y); j++ {
			cost := 1
			if x[i-1] == y[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && x[i-1] == y[j-2] && x[i-2] == y[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(x)][len(y)]
}

// listHint says where the commands or options of s are: `dmzctl help` at the top of a program that has a help command, else `<path> -h`.
func listHint(s *Spec, path []string, kind string) string {
	if len(path) == 1 && kind == "command" {
		for _, c := range s.Subs {
			if c.Name == "help" {
				return fmt.Sprintf("%s help lists the commands.", path[0])
			}
		}
	}
	what := "commands"
	if kind == "option" {
		what = "options"
	}
	return fmt.Sprintf("%s -h lists its %s.", strings.Join(path, " "), what)
}

func subNames(s *Spec) []string {
	out := make([]string, len(s.Subs))
	for i, c := range s.Subs {
		out[i] = c.Name
	}
	return out
}

func longFlagNames(s *Spec) []string {
	var out []string
	for _, f := range s.Flags {
		if f.Hidden {
			continue
		}
		for _, n := range f.Names {
			if strings.HasPrefix(n, "--") {
				out = append(out, n)
			}
		}
	}
	return out
}
