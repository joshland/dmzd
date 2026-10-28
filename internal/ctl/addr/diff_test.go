// SPDX-License-Identifier: GPL-2.0-only

package addr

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

// TestDiff_RCLI24: the mutations of addr give the formula's files, messages and statuses.
func TestDiff_RCLI24(t *testing.T) {
	cases := []struct {
		example string
		args    []string
	}{
		{"gateway-ha-vpn.yml", []string{"add", "lan", "10.10.2.1/24", "--vip", "10.10.2.254/24"}},
		{"gateway-ha-vpn.yml", []string{"add", "lan", "10.10.2.1/24"}},
		{"gateway-ha-vpn.yml", []string{"add", "wan", "--vip", "203.0.113.5/29"}},
		{"gateway-ha-vpn.yml", []string{"add", "wan", "203.0.113.4/29"}},
		{"gateway-ha-vpn.yml", []string{"add", "lan", "10.10.0.129/25", "--vip", "10.10.0.200/25"}},
		{"gateway-ha-vpn.yml", []string{"add", "lan", "10.10.1.1/24", "--vip", "10.10.1.250/24"}},
		{"gateway-ha-vpn.yml", []string{"add", "lan"}},
		{"gateway-ha-vpn.yml", []string{"add", "lan", "banana"}},
		{"gateway-ha-vpn.yml", []string{"rm", "lan", "10.10.1.1/24"}},
		{"gateway-ha-vpn.yml", []string{"rm", "lan", "10.10.1.1/24", "--vip", "10.10.1.254/24"}},
		{"gateway-ha-vpn.yml", []string{"rm", "wan", "203.0.113.6/29"}},
		{"gateway-ha-vpn.yml", []string{"rm", "lan", "10.99.9.9/24"}},
		{"gateway-standalone.yml", []string{"add", "lan", "10.10.1.1/24", "--vip", "10.10.1.254/24"}},
		{"gateway-standalone.yml", []string{"add", "lan", "10.10.1.1/24"}},
		{"gateway-standalone.yml", []string{"add", "wan", "203.0.113.4/29", "--dry-run"}},
		{"gateway-multi-lan.yml", []string{"add", "wan", "203.0.113.4/29"}},
	}
	for _, tc := range cases {
		t.Run(tc.example+" "+join(tc.args), func(t *testing.T) {
			e := newEnv(t, tc.example)
			args := append(append([]string{"addr"}, tc.args...), "--no-apply")
			prc, pout, perr, pcfg := pyCtl(t, e, args...)
			rc := e.ctl(append(append([]string{}, tc.args...), "--no-apply")...)
			if rc != prc || e.out.String() != pout || e.err.String() != perr || e.dump() != pcfg {
				t.Errorf("go rc=%d python rc=%d\n--- go stdout\n%s--- python stdout\n%s--- go stderr\n%s--- python stderr\n%s", rc, prc, e.out, pout, e.err, perr)
				if e.dump() != pcfg {
					t.Errorf("config differs:\n--- go\n%s--- python\n%s", e.dump(), pcfg)
				}
			}
		})
	}
}

func join(a []string) string {
	s := ""
	for _, x := range a {
		s += " " + x
	}
	return s
}
