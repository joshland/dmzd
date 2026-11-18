// SPDX-License-Identifier: GPL-2.0-only

// Package banner prints the short label at the top of every dmzd command, "<tool> <version>", and takes the global --quiet option that turns it off (R-CLI-51).
package banner

import (
	"fmt"
	"io"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// Main is the first call of every command's main: it prints the label when it is wanted and removes --quiet from os.Args, so the command's own argument
// handling never sees it. The label goes to stderr, so the output of a command (JSON, a table, a pipe) stays what it was.
func Main(tool string) {
	os.Args = append(os.Args[:1:1], apply(tool, version.Version, os.Args[1:], os.Stderr, isTerminal(os.Stderr), os.Getenv)...)
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// apply is Main without the process: the label is written to w when stderr is a terminal (tty) or DMZD_BANNER=always, unless --quiet is among the arguments (before
// a lone "--") or DMZD_QUIET is set to anything but "" and "0"; --version and `version` already print it and get no second one. It returns the arguments
// without --quiet.
func apply(tool, ver string, args []string, w io.Writer, tty bool, getenv func(string) string) []string {
	rest := make([]string, 0, len(args))
	quiet := false
	for i, a := range args {
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if a == "--quiet" {
			quiet = true
			continue
		}
		rest = append(rest, a)
	}
	if q := getenv("DMZD_QUIET"); q != "" && q != "0" {
		quiet = true
	}
	if len(rest) > 0 && (rest[0] == "--version" || rest[0] == "version") {
		quiet = true
	}
	if !quiet && (tty || getenv("DMZD_BANNER") == "always") {
		fmt.Fprintf(w, "%s %s\n", tool, ver)
	}
	return rest
}
