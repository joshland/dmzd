// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"flag"
	"strings"
	"testing"
)

// R-WEB-8: `dmzd-webbs install FILE --replace` (the form the usage line, the activity log of R-WEB-42 and FIELD-RUNBOOK.md print) and
// `install --replace FILE` both mean the same.
func TestInstallArgs_RWEB8_FlagBeforeOrAfterTheFile(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		pos     string
		replace bool
	}{
		{[]string{"g.yml"}, "g.yml", false},
		{[]string{"g.yml", "--replace"}, "g.yml", true},
		{[]string{"--replace", "g.yml"}, "g.yml", true},
		{[]string{"a.yml", "b.yml"}, "a.yml b.yml", false},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		replace := fs.Bool("replace", false, "")
		pos := parseInterspersed(fs, tc.args)
		if strings.Join(pos, " ") != tc.pos || *replace != tc.replace {
			t.Errorf("%v: pos %v replace %v", tc.args, pos, *replace)
		}
	}
}
