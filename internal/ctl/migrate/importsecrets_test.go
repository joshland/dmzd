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

func runEnv(t *testing.T, root string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	c.Env = func(k string) string {
		if k == "DMZ_ROOT" {
			return root
		}
		return ""
	}
	code := cli.Execute(c, Root(), args)
	return code, out.String(), errb.String()
}

const heIn = "../../migrate/opnsense/testdata/he-tunnel.xml"

var heArgs = []string{"--mac", "vtnet0=02:00:00:00:00:01", "--mac", "vtnet1=02:00:00:00:00:02"}

// R-MIG-2: without --import-secrets no secret file is made and no value is in any output.
func TestMigrateOPNsense_RMIG2_WithoutTheFlagNoSecretFile(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	code, out, errb := runEnv(t, root, append([]string{"migrate", "opnsense", "--in", heIn, "--out", dir}, heArgs...)...)
	if code != 0 {
		t.Fatalf("code %d %s %s", code, out, errb)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/dmz/he")); err == nil {
		t.Error("a secret directory was made without the flag")
	}
	if strings.Contains(out+errb, "not-a-real-secret") {
		t.Error("a value in the output")
	}
}

// R-MIG-2 exception, R-SEC-41 (Q-WEB-4): with --import-secrets the password is in update.secret (0600, directory 0700) and in no output, file or
// terminal; a second run leaves the file alone and exits 1; --force replaces it.
func TestMigrateOPNsense_RMIG2_ImportSecretsWritesTheFileOnly(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	args := append([]string{"migrate", "opnsense", "--in", heIn, "--out", dir, "--import-secrets"}, heArgs...)
	code, out, errb := runEnv(t, root, args...)
	if code != 0 {
		t.Fatalf("code %d %s %s", code, out, errb)
	}
	f := filepath.Join(root, "etc/dmz/he/update.secret")
	st, err := os.Stat(f)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, st)
	}
	if d, _ := os.Stat(filepath.Dir(f)); d.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", d.Mode().Perm())
	}
	if b, _ := os.ReadFile(f); strings.TrimSpace(string(b)) != "not-a-real-secret" {
		t.Errorf("file content wrong (len %d)", len(b))
	}
	all := out + errb
	for _, n := range []string{"gateway.yml", "migration-report.md"} {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		all += string(b)
	}
	if strings.Contains(all, "not-a-real-secret") || strings.Contains(all, "bm90LWEtcmVhbC1zZWNyZXQ=") {
		t.Error("the value reached an output")
	}
	if !strings.Contains(out, "imported the secret for /etc/dmz/he/update.secret") {
		t.Errorf("no confirmation: %s", out)
	}
	if err := os.WriteFile(f, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errb = runEnv(t, root, args...)
	if b, _ := os.ReadFile(f); code != 1 || string(b) != "mine\n" || !strings.Contains(out, "left alone") || strings.Contains(out+errb, "not-a-real-secret") {
		t.Errorf("an existing file was not left alone: code %d %q %s", code, b, out)
	}
	code, _, _ = runEnv(t, root, append(args, "--force")...)
	if b, _ := os.ReadFile(f); code != 0 || strings.TrimSpace(string(b)) != "not-a-real-secret" {
		t.Errorf("--force: code %d", code)
	}
}
