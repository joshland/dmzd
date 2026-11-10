// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOSFSWriteDurable_RAPPLY55: the file is replaced whole, the mode is set, and no temporary file stays behind.
func TestOSFSWriteDurable_RAPPLY55(t *testing.T) {
	root := t.TempDir()
	o := OSFS{Root: root, NoChown: true}
	if err := os.MkdirAll(filepath.Join(root, "var/lib/x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"one", "two, longer than one"} {
		if err := o.WriteDurable("/var/lib/x/state.json", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(root, "var/lib/x/state.json"))
		if string(b) != content {
			t.Fatalf("content %q", b)
		}
	}
	st, _ := os.Stat(filepath.Join(root, "var/lib/x/state.json"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	ents, _ := os.ReadDir(filepath.Join(root, "var/lib/x"))
	if len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}
	if err := o.WriteDurable("/var/lib/missing/state.json", []byte("x"), 0o600); err == nil {
		t.Error("a write into a missing directory succeeded")
	}
}

// TestOSFSLock_RAPPLY54: a second lock on the same path is refused while the first is held, and works after the release.
func TestOSFSLock_RAPPLY54(t *testing.T) {
	o := OSFS{Root: t.TempDir(), NoChown: true}
	rel, err := o.Lock(LockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Lock(LockPath, false); err == nil {
		t.Fatal("the flock was not exclusive")
	} else if _, ok := err.(*BusyError); !ok {
		t.Fatalf("%T %v", err, err)
	}
	rel()
	rel2, err := o.Lock(LockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	rel2()
}
