// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	code := cli.Execute(c, Root(), args)
	return code, out.String(), errb.String()
}

func Root() *cli.Spec { return &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}} }

func TestMigrateOPNsense_RMIG1_WritesFilesAndExitCode(t *testing.T) {
	dir := t.TempDir()
	in := "../../migrate/opnsense/testdata/pair.xml"
	code, out, _ := run(t, "migrate", "opnsense", "--in", in, "--out", dir, "--mac", "ix0=02:00:00:00:00:01")
	if code != 1 || !strings.Contains(out, "does not validate yet") {
		t.Fatalf("missing MACs: code %d, out %q", code, out)
	}
	for _, f := range []string{"gateway.yml", "migration-report.md"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", f, err, st)
		}
	}
}

func TestMigrateOPNsense_BadArguments(t *testing.T) {
	for _, args := range [][]string{
		{"migrate", "opnsense", "--in", "/nonexistent.xml"},
		{"migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/pair.xml", "--mac", "ix0=nope"},
	} {
		if code, _, errs := run(t, args...); code == 0 || errs == "" {
			t.Errorf("%v: code %d, stderr %q", args, code, errs)
		}
	}
}
