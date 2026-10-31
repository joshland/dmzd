// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-APPLY-4. The first step reads and validates the config and renders; failures come before anything is written, in check mode too:
// unreadable, not YAML, invalid (every error, in validation order).
func TestApply_RAPPLY4_ReadValidateRender(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	missing := filepath.Join(dir, "absent.yml")
	notYAML := write("bad.yml", "wan: [unclosed\n")
	invalid := write("invalid.yml", "hostname: fw-a\nwan:\n  match:\n    mac: aa:bb:cc:dd:ee:01\n")
	tests := []struct {
		name string
		path string
		want string // the stderr text, with the path replaced by %s; a prefix match when full is false
		full bool
	}{
		{"unreadable", missing, "dmzctl: cannot read %s: No such file or directory (run dmz-setup first)\n", true},
		{"not yaml", notYAML, "dmzctl: %s: invalid YAML: ", false},
		{"invalid", invalid, "dmzctl: %s is invalid:\n  - lan: required\n  - wan.address: required (CIDR or 'dhcp')\n  - wan.gateway: required when mode is 'gateway' with a static address\n", true},
	}
	for _, tc := range tests {
		for _, check := range []bool{false, true} {
			name := tc.name
			if check {
				name += " (check mode)"
			}
			t.Run(name, func(t *testing.T) {
				c, out, errb, run := testCtx()
				if rc := ApplyConfig(c, tc.path, ApplyOpts{Check: check}); rc != 1 {
					t.Fatalf("rc = %d, stderr %q", rc, errb)
				}
				want := strings.Replace(tc.want, "%s", tc.path, 1)
				if tc.full && errb.String() != want || !tc.full && !strings.HasPrefix(errb.String(), want) {
					t.Errorf("stderr:\n got: %q\nwant: %q", errb.String(), want)
				}
				if out.Len() != 0 || len(run.Log) != 0 {
					t.Errorf("something ran or was printed before the failure: %q %v", out, run.Log)
				}
			})
		}
	}
	// every error is listed, in validation order
	c, _, errb, _ := testCtx()
	bad := write("two.yml", "hostname: fw-a\nwan:\n  match:\n    mac: aa:bb:cc:dd:ee:01\n  dns: true\n")
	ApplyConfig(c, bad, ApplyOpts{})
	if n := strings.Count(errb.String(), "\n  - "); n < 2 {
		t.Errorf("expected every error, got %d:\n%s", n, errb)
	}
}
