// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// R-WEB-62: the terraform subcommand writes the plan under the operating user's ~/.dmzd/terraform, logs the event (counts and path only) and sets the step.
func TestTerraform_RWEB62_WritesPlanLogsAndSetsStep(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a regular user")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	src, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "Host-A.yml")
	if err := os.WriteFile(f, src, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := terraform([]string{f}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(home, ".dmzd", "terraform", "nodes", "host-a.yml")); err != nil {
		t.Fatal(err)
	}
	logb, _ := os.ReadFile(filepath.Join(home, ".dmzd", "webbs.log"))
	if !strings.Contains(string(logb), "terraform-plan-written") || !strings.Contains(string(logb), "nodes=1") {
		t.Errorf("log lacks the event: %s", logb)
	}
	if strings.Contains(string(logb), "auth_pass") && strings.Contains(string(logb), "password:") {
		t.Error("log carries content")
	}
	st, _ := os.ReadFile(filepath.Join(home, ".dmzd", "webbs.state"))
	if !strings.Contains(string(st), `"step":"terraform-written"`) {
		t.Errorf("state: %s", st)
	}
	if code := terraform([]string{"--dir", "/root/x", f}); code == 0 {
		t.Error("wrote under /root")
	}
}
