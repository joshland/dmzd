// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPrepareDir_RSEC41_HADirIsTraversableByNetworkd: /etc/dmz/ha is made 0750 (networkd, group systemd-network, reads wgha0.key there: report-80);
// every other secret directory 0700; an existing directory is not touched; Write makes /etc/dmz/ha the same way and the secret file stays 0600.
func TestPrepareDir_RSEC41_HADirIsTraversableByNetworkd(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		dir  string
		want os.FileMode
	}{{DirHA, 0o750}, {DirHE, 0o700}, {DirPeer, 0o700}, {DirOSPF, 0o700}, {DirDDNS, 0o700}} {
		real := filepath.Join(root, tc.dir)
		if DirMode(real) != uint32(tc.want) || DirMode(tc.dir) != uint32(tc.want) {
			t.Errorf("%s: DirMode %o, want %o", tc.dir, DirMode(real), tc.want)
		}
		if err := PrepareDir(real); err != nil {
			t.Fatal(err)
		}
		if st, _ := os.Stat(real); st.Mode().Perm() != tc.want {
			t.Errorf("%s: mode %v, want %v", tc.dir, st.Mode().Perm(), tc.want)
		}
	}
	if DirMode("/etc/dmz/xha") != 0o700 {
		t.Error("only /etc/dmz/ha itself is 0750")
	}
	real := filepath.Join(root, DirHA)
	if err := os.Chmod(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PrepareDir(real); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(real); st.Mode().Perm() != 0o700 {
		t.Error("an existing directory is left to the apply and the package")
	}
	other := filepath.Join(t.TempDir(), "etc/dmz/ha/vrrp.secret")
	if err := Write(KeyHAAuth, "/etc/dmz/ha/vrrp.secret", other, []byte("synthetic"), false); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Dir(other)); st.Mode().Perm() != 0o750 {
		t.Errorf("Write: /etc/dmz/ha mode %v, want 0750", st.Mode().Perm())
	}
	if st, _ := os.Stat(other); st.Mode().Perm() != 0o600 {
		t.Errorf("the secret file stays 0600: %v", st.Mode().Perm())
	}
}
