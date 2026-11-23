// SPDX-License-Identifier: GPL-2.0-only

// Package packaging holds the package recipes of dmzd; the test keeps docs/dev/DEPENDENCIES.md in step with packaging/deps.tsv.
package packaging

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDependenciesDocIsGenerated(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	if out, err := exec.Command("python3", "-I", "../tools/gen-deps.py", "--check").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// TestGenMetadataCoversCore checks that the generated Depends (Debian, Ubuntu) and Requires (Fedora, CentOS) hold every always-needed package.
func TestGenMetadataCoversCore(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	raw, err := os.ReadFile("deps.tsv")
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{"debian": 3, "ubuntu": 4, "fedora": 5, "centos": 6}
	for target, c := range col {
		t.Run(target, func(t *testing.T) {
			out, err := exec.Command("python3", "-I", "gen-metadata.py", target).CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			var depends string
			for _, l := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(l, "Depends: ") {
					depends = strings.TrimPrefix(l, "Depends: ")
				}
			}
			have := map[string]bool{}
			for _, n := range strings.Split(depends, ", ") {
				have[n] = true
			}
			want := 0
			for _, l := range strings.Split(string(raw), "\n") {
				cells := strings.Split(l, "\t")
				if strings.HasPrefix(l, "#") || len(cells) <= c || cells[0] != "core" {
					continue
				}
				for _, n := range strings.Fields(cells[c]) {
					n = strings.TrimSuffix(n, "?")
					want++
					if !have[n] {
						t.Errorf("%s: always-needed package %q missing from Depends: %s", target, n, depends)
					}
				}
			}
			if want == 0 {
				t.Fatal("no core packages found in deps.tsv")
			}
		})
	}
}
