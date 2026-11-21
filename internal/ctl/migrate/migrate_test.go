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

// R-RTG-9: the console names every BGP item that was not migrated, and never prints the neighbor's password.
func TestMigrateOPNsense_RRTG9_ConsoleWarnings(t *testing.T) {
	dir := t.TempDir()
	in := "../../migrate/opnsense/testdata/bgp.xml"
	code, out, errb := run(t, "migrate", "opnsense", "--in", in, "--out", dir, "--mac", "ix0=02:00:00:00:00:01", "--mac", "ix1=02:00:00:00:00:02")
	if code != 0 {
		t.Fatalf("code %d, out %q, err %q", code, out, errb)
	}
	for _, want := range []string{
		"warning: BGP, not migrated: neighbor `core0`: session authentication: not migrated, set it up by hand",
		"warning: BGP, not migrated: neighbor `core1`: route reflector client: not migrated",
		"warning: BGP, not migrated: graceful restart is on",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the console lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out+errb, "SECRET-BGP-PASSWORD") {
		t.Error("the console shows a BGP password")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "gateway.yml")); err != nil || strings.Contains(string(b), "SECRET-BGP-PASSWORD") {
		t.Errorf("gateway.yml: %v", err)
	}
}

// R-MIG-13: --name DEV=NAME gives a device its name on the new host; a malformed value is refused.
func TestMigrateOPNsense_RMIG13_NameFlag(t *testing.T) {
	dir := t.TempDir()
	code, out, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--out", dir,
		"--mac", "vtnet0=02:00:00:00:00:01", "--mac", "vtnet1=02:00:00:00:00:02", "--name", "vtnet1=core0")
	if code != 0 {
		t.Fatalf("rc %d\n%s\n%s", code, out, errb)
	}
	b, err := os.ReadFile(filepath.Join(dir, "gateway.yml"))
	if err != nil || !strings.Contains(string(b), "- name: core0\n  kind: ethernet") {
		t.Errorf("the chosen name is not used (%v):\n%s", err, b)
	}
	if code, _, _ := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--name", "vtnet1"); code == 0 {
		t.Error("--name without = must be refused")
	}
}

// R-MIG-14: the --ha-* flags write the ha section of an export that has no CARP addresses; a malformed zone address is refused.
func TestMigrateOPNsense_RMIG14_HAFlags(t *testing.T) {
	dir := t.TempDir()
	code, out, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--out", dir,
		"--mac", "vtnet0=02:00:00:00:00:01", "--mac", "vtnet1=02:00:00:00:00:02",
		"--ha-wan-vip", "203.0.113.3/29", "--ha-lan-vip", "10.20.0.254/24", "--ha-zone-vip", "kubernetes=10.40.0.254/24", "--ha-vlan", "99", "--ha-role", "primary")
	if code != 0 {
		t.Fatalf("rc %d\n%s\n%s", code, out, errb)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "gateway.yml"))
	for _, want := range []string{"ha:\n  enabled: true\n  role: primary", "kind: vlan\n    vlan: 99", "kubernetes:\n      - 10.40.0.254/24"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("lacks %q:\n%s", want, b)
		}
	}
	if code, _, _ := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--ha-zone-vip", "kubernetes"); code == 0 {
		t.Error("--ha-zone-vip without = must be refused")
	}
	if code, _, _ := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--ha-role", "boss"); code == 0 {
		t.Error("--ha-role boss must be refused")
	}
}
