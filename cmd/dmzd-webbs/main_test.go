// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"os/exec"
	"testing"
)

// R-WEB-41: the exit code of a child that ran under sudo is what the parent records: its own code, 0 for success, -1 when it could not run.
func TestExitCode_RWEB41_ChildCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"success", exec.Command("sh", "-c", "exit 0").Run(), 0},
		{"exit 3", exec.Command("sh", "-c", "exit 3").Run(), 3},
		{"cannot run", exec.Command("/nonexistent/dmzd-test-binary").Run(), -1},
		{"other error", errors.New("x"), -1},
	} {
		if got := exitCode(tc.err); got != tc.want {
			t.Errorf("%s: exitCode = %d, want %d", tc.name, got, tc.want)
		}
	}
}
