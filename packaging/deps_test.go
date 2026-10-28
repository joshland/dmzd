// SPDX-License-Identifier: GPL-2.0-only

// Package packaging holds the package recipes of dmzd; the test keeps docs/DEPENDENCIES.md in step with packaging/deps.tsv.
package packaging

import (
	"os/exec"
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
