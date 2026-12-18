// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestScrubCmd_RMIG22_WritesBesideTheInputAndKeepsTheMapPrivate: the default output is FILE.scrubbed.xml, the map is 0600, neither replaces
// a file that exists, and --out - writes the export to standard output and the summary to standard error.
func TestScrubCmd_RMIG22_WritesBesideTheInputAndKeepsTheMapPrivate(t *testing.T) {
	dir := t.TempDir()
	src, err := os.ReadFile("../../migrate/opnsense/testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(in, src, 0o600); err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(dir, "map.tsv")
	code, out, errs := run(t, "migrate", "scrub", in, "--keep-map", mp)
	if code != 0 || !strings.Contains(out, "secrets") || !strings.Contains(out, "read it before you share it") {
		t.Fatalf("code %d, out %q, stderr %q", code, out, errs)
	}
	got, err := os.ReadFile(filepath.Join(dir, "config.scrubbed.xml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"SECRET-CARP", "SECRET-SYNC", "PRIVATE-KEY-MATERIAL", "fw-a", "203.0.113.2"} {
		if strings.Contains(string(got), raw) {
			t.Errorf("%q is in the scrubbed file", raw)
		}
	}
	if st, err := os.Stat(mp); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("map: %v %v", st, err)
	}
	if m, _ := os.ReadFile(mp); !strings.Contains(string(m), "\tfw-a\n") || strings.Contains(string(m), "SECRET") {
		t.Errorf("the map names the names and no secret:\n%s", m)
	}
	if code, _, errs := run(t, "migrate", "scrub", in); code == 0 || !strings.Contains(errs, "exists: not replaced") {
		t.Errorf("a second run replaced the output: %d %q", code, errs)
	}
	code, out, errs = run(t, "migrate", "scrub", in, "--out", "-")
	if code != 0 || !strings.HasPrefix(out, "<?xml") || strings.Contains(out, "SECRET-CARP") || !strings.Contains(errs, "standard output") {
		t.Errorf("--out -: code %d, stderr %q", code, errs)
	}
	if code, _, errs := run(t, "migrate", "scrub", filepath.Join(dir, "missing.xml")); code == 0 || !strings.Contains(errs, "cannot read") {
		t.Errorf("missing input: %d %q", code, errs)
	}
}
