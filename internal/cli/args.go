// SPDX-License-Identifier: GPL-2.0-only

// Package cli is the command-line framework of dmzctl and its siblings: argparse-compatible parsing (R-CLI-4), exit codes (R-CLI-3), the shared
// output formats (R-CLI-5), the config-edit pipeline (R-CLI-6) and the helpers the commands share (running tools, reading files).
package cli

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
)

// Kind is how an option takes its value.
type Kind int

const (
	Bool   Kind = iota // --flag
	String             // --opt VALUE
	Int                // --opt N
	Append             // --opt VALUE, repeatable
)

// Flag is an option.
type Flag struct {
	Names    []string // "-c", "--config"
	Dest     string
	Kind     Kind
	Default  string
	Choices  []string
	Required bool
	Metavar  string
	Help     string
	Hidden   bool // left out of the usage and help text (an internal flag)
}

// N says how many values a positional takes.
type N int

const (
	One      N = iota // exactly one
	Optional          // zero or one
	Star              // zero or more
	Plus              // one or more
)

// Arg is a positional argument.
type Arg struct {
	Name    string
	N       N
	Choices []string
	// Complete lists values the shell offers without the parser refusing others (the help topics, R-CLI-69).
	Complete []string
	// CompleteCmd is a shell command whose output (words, one per line) the generated completion script offers for this argument, run when
	// the user presses tab (R-CLI-69), e.g. `ls /sys/class/net 2>/dev/null`.
	CompleteCmd string
	// OnMissing, when set, returns text that Execute prints after the usage error of a missing argument (e.g. the valid values).
	OnMissing func(c *Ctx) string
	Help      string
}

// Spec is a command or a command group (a Spec with Subs).
type Spec struct {
	Name  string
	Help  string // one line, in the parent's list
	Desc  string // longer text for -h
	Flags []*Flag
	Args  []*Arg
	Subs  []*Spec
	// Run executes the command and returns its exit status. Groups have no Run.
	Run func(c *Ctx, a *Args) int
	// Root is what the command needs of its user (R-CLI-89); RootInherit takes the parent's. RootFn, when set, decides from the parsed
	// arguments (a dry run that needs nothing) and returns RootInherit to fall back to Root.
	Root   RootNeed
	RootFn func(a *Args) RootNeed
	// Short, when set, is printed instead of the generated help for -h and for a bare call of this group (the short top-level help, R-CLI-90).
	Short string
}

// Args holds the parsed values.
type Args struct {
	vals map[string]any
	// Rest are the positionals not claimed by a declared Arg (never set by this parser; reserved for passthrough commands).
	Path []string // the command path, "dmzctl vpn client add"
}

func (a *Args) Bool(dest string) bool { v, _ := a.vals[dest].(bool); return v }
func (a *Args) Str(dest string) string {
	switch v := a.vals[dest].(type) {
	case string:
		return v
	case []string:
		if len(v) > 0 {
			return v[0]
		}
	}
	return ""
}
func (a *Args) Int(dest string) int       { v, _ := a.vals[dest].(int); return v }
func (a *Args) List(dest string) []string { v, _ := a.vals[dest].([]string); return v }

// Has reports that an option was given or a positional present.
func (a *Args) Has(dest string) bool { _, ok := a.vals[dest]; return ok }

// usageError is a parse failure: usage and the message on stderr, exit 2.
type usageError struct {
	spec *Spec
	path []string
	msg  string
}

func (e *usageError) Error() string { return e.msg }

// RemoteHook runs a command against a remote dmzd when --host (or $DMZCTL_HOST) is set (Q-REMOTE-1). It is set by internal/ctl/remotecmd.
var RemoteHook func(c *Ctx, host string, spec *Spec, a *Args) int

// Execute parses argv (without the program name) against root and runs the command. It returns the exit status.
func Execute(c *Ctx, root *Spec, argv []string) (code int) {
	// R-LOG-12: the outermost Execute of a process opens the operations journal and records every command the run executes; a nested one
	// (bootstrap running host takeover) is a step of the same run.
	outer := c.Journal == nil
	if outer {
		env := c.Env
		if env == nil {
			env = func(string) string { return "" }
		}
		c.Journal = journal.Open(env("DMZ_ROOT"), env, c.Prog, argv, c.Now)
		c.Runner = c.Journal.Wrap(c.Runner)
		defer func() { c.Journal.End(code) }()
	} else {
		c.Journal.Event("step", root.Name+" "+strings.Join(journal.RedactArgv(argv), " "))
	}
	spec, args, err := parse(root, root.Name, argv)
	if err != nil {
		switch e := err.(type) {
		case *helpRequest:
			fmt.Fprint(c.Stdout, helpFor(e.spec, e.path))
			return e.code
		case *unknownError:
			fmt.Fprint(c.Stderr, e.text())
			return 2
		case *usageError:
			fmt.Fprint(c.Stderr, usageText(e.spec, e.path))
			fmt.Fprintf(c.Stderr, "%s: error: %s\n", strings.Join(e.path, " "), e.msg)
			if strings.HasPrefix(e.msg, "the following arguments are required") {
				for _, a := range e.spec.Args {
					if a.OnMissing != nil {
						fmt.Fprint(c.Stderr, a.OnMissing(c))
					}
				}
			}
			return 2
		}
		fmt.Fprintf(c.Stderr, "%v\n", err)
		return 2
	}
	// The root flag has its own key: a subcommand's own --host (dhcp reserve --host NAME) must not select the remote transport.
	if h := args.Str("remote_host"); h == "" && c.Prog == "dmzctl" {
		args.vals["remote_host"] = c.Env("DMZCTL_HOST")
	}
	if h := args.Str("remote_host"); h != "" && RemoteHook != nil {
		return RemoteHook(c, h, spec, args)
	}
	if spec.Run == nil {
		fmt.Fprint(c.Stdout, helpFor(spec, args.Path))
		return 2
	}
	// R-CLI-89: the root rule, once per process (a nested Execute is a step of a command that passed it)
	if outer && !checkRoot(c, root, args, argv) {
		return 1
	}
	return spec.Run(c, args)
}

// helpFor is the help of s: its Short text when it has one (the short top-level help, R-CLI-90), else the generated one.
func helpFor(s *Spec, path []string) string {
	if s.Short != "" {
		return s.Short
	}
	return helpText(s, path)
}

// FullHelp is the generated help of s with every command and option (`dmzctl help --all`, R-CLI-90).
func FullHelp(s *Spec, path []string) string { return helpText(s, path) }

type helpRequest struct {
	spec *Spec
	path []string
	code int
}

func (h *helpRequest) Error() string { return "help" }

func parse(root *Spec, prog string, argv []string) (*Spec, *Args, error) {
	spec := root
	path := []string{prog}
	args := &Args{vals: map[string]any{}}
	for {
		rest, sub, err := parseLevel(spec, path, argv, args)
		if err != nil {
			return nil, nil, err
		}
		if sub == nil {
			args.Path = path
			return spec, args, finish(spec, path, args, rest)
		}
		spec, path, argv = sub.spec, append(path, sub.spec.Name), sub.rest
	}
}

type subCall struct {
	spec *Spec
	rest []string
}

// matchFlag finds the option a token names: exact, or a unique prefix of a long option (R-CLI-4).
func matchFlag(s *Spec, tok string) (*Flag, string, bool, error) {
	name, val, hasVal := tok, "", false
	if strings.HasPrefix(tok, "--") {
		if i := strings.Index(tok, "="); i >= 0 {
			name, val, hasVal = tok[:i], tok[i+1:], true
		}
		var exact *Flag
		var cands []*Flag
		var names []string
		for _, f := range s.Flags {
			for _, n := range f.Names {
				if n == name {
					exact = f
				}
				if strings.HasPrefix(n, name) && strings.HasPrefix(n, "--") {
					cands = append(cands, f)
					names = append(names, n)
				}
			}
		}
		if exact != nil {
			return exact, val, hasVal, nil
		}
		uniq := map[*Flag]bool{}
		for _, f := range cands {
			uniq[f] = true
		}
		switch {
		case len(uniq) == 1:
			return cands[0], val, hasVal, nil
		case len(uniq) > 1:
			sort.Strings(names)
			return nil, "", false, fmt.Errorf("ambiguous option: %s could match %s", name, strings.Join(names, ", "))
		}
		return nil, "", false, nil
	}
	// short option, possibly with the value attached (-cFILE)
	if len(tok) >= 2 && tok[0] == '-' {
		sn := tok[:2]
		for _, f := range s.Flags {
			for _, n := range f.Names {
				if n == sn {
					if len(tok) > 2 {
						if f.Kind == Bool {
							return nil, "", false, nil
						}
						return f, strings.TrimPrefix(tok[2:], "="), true, nil
					}
					return f, "", false, nil
				}
			}
		}
	}
	return nil, "", false, nil
}

func isNegativeNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil && strings.HasPrefix(s, "-")
}

// negativeSpan is a relative time such as -5m or -2h (journalctl's --since form, which `dmzctl diag --since` documents); no option looks like
// one, so it is a value, not a flag (field, 2026-12-31: `--since "-2h"` was refused).
var negativeSpan = regexp.MustCompile(`^-[0-9]+(\.[0-9]+)?(us|ms|s|sec|m|min|h|d|w)$`)

// parseLevel reads the options and positionals of one level. A group takes its subcommand from the first positional and hands over the rest.
func parseLevel(s *Spec, path []string, argv []string, args *Args) ([]string, *subCall, error) {
	var pos []string
	var unknown []string
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		switch {
		case tok == "--":
			pos = append(pos, argv[i+1:]...)
			i = len(argv)
		case tok == "-h" || tok == "--help":
			return nil, nil, &helpRequest{s, path, 0}
		case strings.HasPrefix(tok, "-") && tok != "-" && !isNegativeNumber(tok):
			if strings.HasPrefix(tok, "--") && len(tok) > 2 {
				// -h and --help by prefix
				name := tok
				if j := strings.Index(name, "="); j >= 0 {
					name = name[:j]
				}
				if strings.HasPrefix("--help", name) && len(name) > 2 && !flagHasPrefix(s, name) {
					return nil, nil, &helpRequest{s, path, 0}
				}
			}
			f, val, hasVal, err := matchFlag(s, tok)
			if err != nil {
				return nil, nil, &usageError{s, path, err.Error()}
			}
			if f == nil {
				unknown = append(unknown, tok)
				continue
			}
			if f.Kind == Bool {
				if hasVal {
					return nil, nil, &usageError{s, path, fmt.Sprintf("argument %s: ignored explicit argument '%s'", flagName(f), val)}
				}
				args.vals[f.Dest] = true
				continue
			}
			if !hasVal {
				if i+1 >= len(argv) || (strings.HasPrefix(argv[i+1], "-") && !isNegativeNumber(argv[i+1]) && !negativeSpan.MatchString(argv[i+1]) && argv[i+1] != "-") {
					return nil, nil, &usageError{s, path, fmt.Sprintf("argument %s: expected one argument", flagName(f))}
				}
				i++
				val = argv[i]
			}
			if err := store(f, args, val); err != nil {
				return nil, nil, &usageError{s, path, err.Error()}
			}
		default:
			if len(s.Subs) > 0 {
				var sub *Spec
				for _, c := range s.Subs {
					if c.Name == tok {
						sub = c
					}
				}
				if sub == nil && s.Run != nil { // a group that also runs (`change [FILE]`, R-CLI-91) takes the word as its positional
					pos = append(pos, tok)
					continue
				}
				if sub == nil {
					// R-CLI-88: the near matches, not the list
					return nil, nil, &unknownError{path, "command", tok, suggest(tok, subNames(s)), listHint(s, path, "command")}
				}
				// the options seen so far belong to this level; the rest goes to the subcommand
				if len(unknown) > 0 {
					return nil, nil, unknownOption(s, path, unknown[0])
				}
				return nil, &subCall{sub, argv[i+1:]}, nil
			}
			pos = append(pos, tok)
		}
	}
	if len(unknown) > 0 {
		return nil, nil, unknownOption(s, path, unknown[0])
	}
	return pos, nil, nil
}

// unknownOption is the error of an option s does not have (R-CLI-88): the closest long option of s is suggested.
func unknownOption(s *Spec, path []string, tok string) error {
	name, _, _ := strings.Cut(tok, "=")
	var near []string
	if strings.HasPrefix(name, "--") {
		near = suggest(name, longFlagNames(s))
	}
	return &unknownError{path, "option", name, near, listHint(s, path, "option")}
}

func flagHasPrefix(s *Spec, name string) bool {
	for _, f := range s.Flags {
		for _, n := range f.Names {
			if strings.HasPrefix(n, name) {
				return true
			}
		}
	}
	return false
}

func flagName(f *Flag) string { return strings.Join(f.Names, "/") }

func store(f *Flag, args *Args, val string) error {
	if len(f.Choices) > 0 {
		ok := false
		for _, c := range f.Choices {
			if c == val {
				ok = true
			}
		}
		if !ok {
			q := make([]string, len(f.Choices))
			for i, c := range f.Choices {
				q[i] = "'" + c + "'"
			}
			return fmt.Errorf("argument %s: invalid choice: '%s' (choose from %s)", flagName(f), val, strings.Join(q, ", "))
		}
	}
	switch f.Kind {
	case Int:
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("argument %s: invalid int value: '%s'", flagName(f), val)
		}
		args.vals[f.Dest] = n
	case Append:
		l, _ := args.vals[f.Dest].([]string)
		args.vals[f.Dest] = append(l, val)
	default:
		args.vals[f.Dest] = val
	}
	return nil
}

// finish assigns positionals, applies defaults and checks the required options.
func finish(s *Spec, path []string, args *Args, pos []string) error {
	// positionals in order, with their counts
	i := 0
	for ai, a := range s.Args {
		remainingRequired := 0
		for _, b := range s.Args[ai+1:] {
			if b.N == One || b.N == Plus {
				remainingRequired++
			}
		}
		avail := len(pos) - i - remainingRequired
		switch a.N {
		case One:
			if i >= len(pos) {
				return &usageError{s, path, "the following arguments are required: " + missingNames(s.Args[ai:])}
			}
			if err := storePos(s, path, a, args, pos[i]); err != nil {
				return err
			}
			i++
		case Optional:
			if avail > 0 && i < len(pos) {
				if err := storePos(s, path, a, args, pos[i]); err != nil {
					return err
				}
				i++
			}
		case Star, Plus:
			n := avail
			if n < 0 {
				n = 0
			}
			if a.N == Plus && n == 0 {
				return &usageError{s, path, "the following arguments are required: " + missingNames(s.Args[ai:])}
			}
			var l []string
			for k := 0; k < n && i < len(pos); k++ {
				if len(a.Choices) > 0 {
					if err := storePos(s, path, a, args, pos[i]); err != nil {
						return err
					}
				}
				l = append(l, pos[i])
				i++
			}
			if len(l) > 0 || a.N == Star {
				args.vals[a.Name] = l
			}
		}
	}
	if i < len(pos) {
		return &usageError{s, path, "unrecognized arguments: " + strings.Join(pos[i:], " ")}
	}
	var missing []string
	for _, f := range s.Flags {
		if !args.Has(f.Dest) {
			if f.Default != "" {
				switch f.Kind {
				case Int:
					n, _ := strconv.Atoi(f.Default)
					args.vals[f.Dest] = n
				case Bool:
				default:
					args.vals[f.Dest] = f.Default
				}
			} else if f.Required {
				missing = append(missing, flagName(f))
			}
		}
	}
	if len(missing) > 0 {
		return &usageError{s, path, "the following arguments are required: " + strings.Join(missing, ", ")}
	}
	return nil
}

func missingNames(a []*Arg) string {
	var out []string
	for _, x := range a {
		if x.N == One || x.N == Plus {
			out = append(out, x.Name)
		}
	}
	return strings.Join(out, ", ")
}

func storePos(s *Spec, path []string, a *Arg, args *Args, val string) error {
	if len(a.Choices) > 0 {
		ok := false
		for _, c := range a.Choices {
			if c == val {
				ok = true
			}
		}
		if !ok {
			q := make([]string, len(a.Choices))
			for i, c := range a.Choices {
				q[i] = "'" + c + "'"
			}
			return &usageError{s, path, fmt.Sprintf("argument %s: invalid choice: '%s' (choose from %s)", a.Name, val, strings.Join(q, ", "))}
		}
	}
	if a.N == One || a.N == Optional {
		args.vals[a.Name] = val
	}
	return nil
}

func usageText(s *Spec, path []string) string {
	var parts []string
	for _, f := range s.Flags {
		if f.Hidden {
			continue
		}
		n := f.Names[0]
		if f.Kind != Bool {
			m := f.Metavar
			if m == "" {
				m = strings.ToUpper(strings.TrimLeft(f.Dest, "-"))
			}
			n += " " + m
		}
		if f.Required {
			parts = append(parts, n)
		} else {
			parts = append(parts, "["+n+"]")
		}
	}
	if len(s.Subs) > 0 {
		names := make([]string, len(s.Subs))
		for i, c := range s.Subs {
			names[i] = c.Name
		}
		parts = append(parts, "{"+strings.Join(names, ",")+"} ...")
	}
	for _, a := range s.Args {
		switch a.N {
		case One:
			parts = append(parts, a.Name)
		case Optional:
			parts = append(parts, "["+a.Name+"]")
		case Star:
			parts = append(parts, "["+a.Name+" ...]")
		case Plus:
			parts = append(parts, a.Name+" ...")
		}
	}
	return "usage: " + strings.Join(path, " ") + " [-h] " + strings.Join(parts, " ") + "\n"
}

func helpText(s *Spec, path []string) string {
	var b strings.Builder
	b.WriteString(usageText(s, path))
	if s.Desc != "" {
		b.WriteString("\n" + s.Desc + "\n")
	} else if s.Help != "" {
		b.WriteString("\n" + s.Help + "\n")
	}
	if len(s.Subs) > 0 {
		b.WriteString("\ncommands:\n")
		for _, c := range s.Subs {
			fmt.Fprintf(&b, "  %-18s %s\n", c.Name, c.Help)
		}
	}
	if len(s.Args) > 0 {
		b.WriteString("\npositional arguments:\n")
		for _, a := range s.Args {
			fmt.Fprintf(&b, "  %-18s %s\n", a.Name, a.Help)
		}
	}
	b.WriteString("\noptions:\n  -h, --help         show this help message and exit\n")
	for _, f := range s.Flags {
		if f.Hidden {
			continue
		}
		n := strings.Join(f.Names, ", ")
		if f.Kind != Bool {
			m := f.Metavar
			if m == "" {
				m = strings.ToUpper(f.Dest)
			}
			n += " " + m
		}
		fmt.Fprintf(&b, "  %-18s %s\n", n, f.Help)
	}
	return b.String()
}

var _ = io.Discard
