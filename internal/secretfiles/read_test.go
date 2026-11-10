// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRead_RSEC16: the checks of R-SEC-16 on the open descriptor, and the first line is what comes back.
func TestRead_RSEC16(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	good := write("good", "\n  s3cretvalue  \nsecond line\n", 0o600)
	if b, err := Read(good, Policy{}); err != nil || string(b) != "s3cretvalue" {
		t.Fatalf("%q %v", b, err)
	}
	if b, err := Read(write("ro", "abc\n", 0o400), Policy{}); err != nil || string(b) != "abc" {
		t.Errorf("mode 0400: %q %v", b, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path, want string
		pol              Policy
	}{
		{"a symlink", link, "symbolic link", Policy{}},
		{"mode 0644", write("world", "abc\n", 0o644), "mode 0644", Policy{}},
		{"mode 0640", write("group", "abc\n", 0o640), "mode 0640", Policy{}},
		{"empty", write("empty", "", 0o600), "is empty", Policy{}},
		{"only blank lines", write("blank", " \n\n\t\n", 0o600), "is empty", Policy{}},
		{"too short", write("short", "abc\n", 0o600), "at least 32", Policy{MinLen: 32}},
		{"too long", write("long", strings.Repeat("x", 20)+"\n", 0o600), "at most 8", Policy{MaxLen: 8}},
		{"a directory", dir, "is not a regular file", Policy{}},
		{"huge", write("huge", strings.Repeat("x", MaxSecretFile+1), 0o600), "larger than", Policy{}},
		{"missing", filepath.Join(dir, "nope"), "no such file", Policy{}},
	} {
		_, err := Read(c.path, c.pol)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && strings.Contains(err.Error(), "abc") && c.name != "missing" {
			t.Errorf("%s: the error shows the content: %v", c.name, err)
		}
	}
}
