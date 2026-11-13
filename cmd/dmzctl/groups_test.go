// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-4 (regression, report-11): every command package under internal/ctl that registers a command is imported by groups.go; the A-7 move of the Kea client
// dropped the dhcp import and dmzctl lost `dhcp`.
func TestGroups_RCLI4_EveryRegisteringPackageIsImported(t *testing.T) {
	var groups strings.Builder
	srcs, _ := filepath.Glob("*.go")
	for _, f := range srcs {
		if !strings.HasSuffix(f, "_test.go") {
			b, _ := os.ReadFile(f)
			groups.Write(b)
		}
	}
	dirs, _ := filepath.Glob("../../internal/ctl/*")
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(d, "*.go"))
		registers := false
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(f)
			if strings.Contains(string(b), "cli.Register(") {
				registers = true
			}
		}
		if name := filepath.Base(d); registers && !strings.Contains(groups.String(), "/internal/ctl/"+name+"\"") {
			t.Errorf("internal/ctl/%s registers a command but cmd/dmzctl/the dmzctl sources do not import it", name)
		}
	}
}
