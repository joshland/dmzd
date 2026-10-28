// SPDX-License-Identifier: GPL-2.0-only

package fw

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// pyCtl runs the formula's dmzctl on a copy of the config; skipped when python3 or the formula tree is missing.
func pyCtl(t *testing.T, e *env, args ...string) (rc int, out, errs, cfg string) {
	t.Helper()
	formula, _ := filepath.Abs(filepath.Join("..", "..", "..", "..", "dmz-formula"))
	if _, err := os.Stat(filepath.Join(formula, "bin", "dmzctl")); err != nil {
		t.Skip("the formula tree is not available")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not available")
	}
	root := t.TempDir()
	path := filepath.Join(root, "gateway.yml")
	b, _ := os.ReadFile(e.cfg)
	_ = os.WriteFile(path, b, 0o644)
	cmd := exec.Command("python3", append([]string{filepath.Join(formula, "bin", "dmzctl"), "-c", path}, args...)...)
	cmd.Env = append(os.Environ(), "DMZ_ROOT="+root, "PATH=/nonexistent")
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	rc = 0
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if err != nil {
		t.Skipf("python3: %v", err)
	}
	b, _ = os.ReadFile(path)
	return rc, so.String(), se.String(), string(b)
}

// TestDiff_RCLI25: the mutations of fw forward and fw snat give the formula's files, messages and statuses.
func TestDiff_RCLI25(t *testing.T) {
	cases := [][]string{
		{"forward", "add", "--proto", "udp", "--port", "51820", "--to", "10.10.0.12"},
		{"forward", "add", "--proto", "tcp", "--port", "443", "--to", "10.10.0.12"},
		{"forward", "add", "--proto", "tcp", "--port", "8080", "--to", "10.10.0.12", "--to-port", "80"},
		{"forward", "add", "--proto", "tcp", "--port", "0", "--to", "10.10.0.12"},
		{"forward", "add", "--proto", "tcp", "--port", "x", "--to", "10.10.0.12"},
		{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "nope"},
		{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "172.16.0.5"},
		{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "10.10.0.12", "--wan-ip", "203.0.113.2"},
		{"forward", "rm", "--proto", "tcp", "--port", "443"},
		{"forward", "rm", "--proto", "udp", "--port", "9"},
		{"forward", "rm", "--proto", "udp", "--port", "9", "--wan-ip", "1.2.3.4"},
		{"snat", "add", "--from", "10.10.0.20", "--wan-ip", "203.0.113.2"},
		{"snat", "add", "--from", "10.10.0.0/24", "--wan-ip", "203.0.113.2"},
		{"snat", "add", "--from", "10.10.0.21/24", "--wan-ip", "203.0.113.2"},
		{"snat", "add", "--from", "10.99.0.1", "--wan-ip", "203.0.113.2"},
		{"snat", "add", "--from", "nope", "--wan-ip", "203.0.113.2"},
		{"snat", "rm", "--from", "10.10.0.20"},
		{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "10.10.0.12", "--dry-run"},
	}
	for _, args := range cases {
		t.Run(join(args), func(t *testing.T) {
			e := newEnv(t, "gateway-standalone.yml")
			prc, pout, perr, pcfg := pyCtl(t, e, append(append([]string{"fw"}, args...), "--no-apply")...)
			rc := e.ctl(append(append([]string{}, args...), "--no-apply")...)
			if rc != prc || e.out.String() != pout || e.err.String() != perr || e.dump() != pcfg {
				t.Errorf("go rc=%d python rc=%d\n--- go stdout\n%s--- python stdout\n%s--- go stderr\n%s--- python stderr\n%s", rc, prc, e.out, pout, e.err, perr)
				if e.dump() != pcfg {
					t.Errorf("config differs:\n--- go\n%s--- python\n%s", e.dump(), pcfg)
				}
			}
		})
	}
}

// TestDiffList_RCLI25: the list commands print what the formula prints.
func TestDiffList_RCLI25(t *testing.T) {
	for _, args := range [][]string{{"forward", "list"}, {"snat", "list"}} {
		e := newEnv(t, "gateway-standalone.yml")
		_, pout, _, _ := pyCtl(t, e, append([]string{"fw"}, args...)...)
		e.ctl(args...)
		if e.out.String() != pout {
			t.Errorf("%v: go %q python %q", args, e.out, pout)
		}
	}
}

func join(a []string) string {
	s := ""
	for _, x := range a {
		s += " " + x
	}
	return s
}
