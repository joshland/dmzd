// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-SEC-38, R-SEC-41: Write makes the directory 0700 and the file 0600, never replaces without force, refuses a path outside the key's directory,
// and its errors never hold the value.
func TestWrite_RSEC41_ModesNoClobberAndConfinement(t *testing.T) {
	root := t.TempDir()
	logical := "/etc/dmz/he/update.secret"
	real := filepath.Join(root, logical)
	if err := Write(KeyHE, logical, real, []byte("v1-synthetic"), false); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(real); st.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Dir(real)); st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", st.Mode().Perm())
	}
	err := Write(KeyHE, logical, real, []byte("v2-synthetic"), false)
	if !errors.Is(err, ErrExists) || strings.Contains(err.Error(), "synthetic") {
		t.Errorf("err = %v", err)
	}
	if b, _ := os.ReadFile(real); string(b) != "v1-synthetic\n" {
		t.Error("an existing file was replaced without force")
	}
	if err := Write(KeyHE, logical, real, []byte("v2-synthetic"), true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(real); string(b) != "v2-synthetic\n" {
		t.Error("force did not replace")
	}
	if err := Write(KeyHE, "/etc/dmz/he/sub/x", filepath.Join(root, "x"), []byte("v"), false); err == nil {
		t.Error("a path outside the directory was written")
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(real), ".dmz-secret-*"))
	if len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}
