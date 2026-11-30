// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestNetworkdKeys_RAPPLY61_ApplyCorrectsAccessEveryTime: report-80. The HA overlay key had the pair key's bytes, so the apply returned before it looked at
// /etc/dmz/ha, which was 0700 root:root, and networkd could not read wgha0.key at the next boot. Every apply with the overlay (and with admin overlay keys)
// now puts the directory at 0750 root:systemd-network and the key at 0640 root:systemd-network, reports a change only when it corrected one, and never
// touches the other secret files in the directory.
func TestNetworkdKeys_RAPPLY61_ApplyCorrectsAccessEveryTime(t *testing.T) {
	tests := []struct {
		name     string
		dir      string // the key directory
		key      string // the key networkd reads
		dirMode  uint32
		dirGroup string
		keyMode  uint32
		keyGroup string
		want     []string // substrings of the changes; nil: no change
	}{
		{"ha dir 0700 root:root, key right", "/etc/dmz/ha", "/etc/dmz/ha/wgha0.key", 0o700, "root", 0o640, "systemd-network",
			[]string{"mode of the key directory /etc/dmz/ha from 0700 to 0750", "owner of the key directory /etc/dmz/ha from root:root to root:systemd-network"}},
		{"ha key 0600 root", "/etc/dmz/ha", "/etc/dmz/ha/wgha0.key", 0o750, "systemd-network", 0o600, "root",
			[]string{"mode of the key /etc/dmz/ha/wgha0.key from 0600 to 0640", "owner of the key /etc/dmz/ha/wgha0.key from root:root"}},
		{"ha key too open", "/etc/dmz/ha", "/etc/dmz/ha/wgha0.key", 0o750, "systemd-network", 0o644, "systemd-network",
			[]string{"mode of the key /etc/dmz/ha/wgha0.key from 0644 to 0640"}},
		{"ha all right", "/etc/dmz/ha", "/etc/dmz/ha/wgha0.key", 0o750, "systemd-network", 0o640, "systemd-network", nil},
		{"admin dir and key wrong", "/etc/dmz/admin", "/etc/dmz/admin/wgadm-lan.key", 0o700, "root", 0o600, "root",
			[]string{"key directory /etc/dmz/admin from 0700", "the key /etc/dmz/admin/wgadm-lan.key from 0600 to 0640", "owner of the key /etc/dmz/admin/wgadm-lan.key"}},
		{"admin all right", "/etc/dmz/admin", "/etc/dmz/admin/wgadm-lan.key", 0o750, "systemd-network", 0o640, "systemd-network", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			p.AddFile("/etc/systemd/network/07-dmz-wgha.netdev", "x", plan.Component("network"))
			fsys := NewMemFS()
			fsys.Groups["systemd-network"] = true
			fsys.Put("/var/lib/dmz/ha/pair.key", "KEY1\n", 0o600)
			fsys.Put("/etc/dmz/ha/vrrp.secret", "s\n", 0o600)
			fsys.Put(tc.key, "KEY1\n", tc.keyMode)
			_ = fsys.Chown(tc.key, "root", tc.keyGroup)
			_ = fsys.Chmod(tc.dir, tc.dirMode)
			_ = fsys.Chown(tc.dir, "root", tc.dirGroup)
			x := Extras{LinkOverlayKey: "/var/lib/dmz/ha/pair.key"}
			if tc.dir == "/etc/dmz/admin" {
				x = Extras{AdminKeys: []string{tc.key}}
				fsys.Put("/etc/dmz/admin/wgadm-lan.pub", "pub\n", 0o644)
			}
			e, fsys, _ := newEnvOn(t, fsys, p, x, nil)
			r := apply(t, e)
			var mine []string
			for _, c := range r.Changes {
				if strings.Contains(c, tc.dir) {
					mine = append(mine, c)
				}
			}
			all := strings.Join(mine, "\n")
			for _, w := range tc.want {
				if !strings.Contains(all, w) {
					t.Errorf("change %q missing in:\n%s", w, all)
				}
			}
			if tc.want == nil && len(mine) != 0 {
				t.Errorf("nothing to correct, yet:\n%s", all)
			}
			if fi, _ := fsys.Lstat(tc.dir); fi.Mode != 0o750 || fi.Owner != "root" || fi.Group != "systemd-network" {
				t.Errorf("dir %+v", fi)
			}
			if fi, _ := fsys.Lstat(tc.key); fi.Mode != 0o640 || fi.Owner != "root" || fi.Group != "systemd-network" {
				t.Errorf("key %+v", fi)
			}
			if c, _ := fsys.Content(tc.key); c != "KEY1\n" && tc.dir == "/etc/dmz/ha" {
				t.Errorf("key content %q", c)
			}
			if fi, _ := fsys.Lstat("/etc/dmz/ha/vrrp.secret"); fi.Mode != 0o600 || fi.Group != "root" {
				t.Errorf("the other secrets stay 0600 root: %+v", fi)
			}
			e, _, _ = newEnvOn(t, fsys, p, x, nil) // the second apply has nothing to correct
			for _, c := range apply(t, e).Changes {
				if strings.Contains(c, tc.dir) {
					t.Errorf("second apply: %s", c)
				}
			}
		})
	}
}

// TestNetworkdKeys_RAPPLY61_NoOwnerWithoutTheGroup: without SetOwner or the systemd-network group the owner is never changed (an unprivileged run, a host
// without networkd); the mode still is.
func TestNetworkdKeys_RAPPLY61_NoOwnerWithoutTheGroup(t *testing.T) {
	fsys := NewMemFS()
	fsys.Put("/etc/dmz/ha/wgha0.key", "K\n", 0o600)
	_ = fsys.Chmod("/etc/dmz/ha", 0o700)
	got, err := NetworkdKeyAccess(fsys, true, "/etc/dmz/ha", []string{"/etc/dmz/ha/wgha0.key"})
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if fi, _ := fsys.Lstat("/etc/dmz/ha"); fi.Mode != 0o750 || fi.Group != "root" {
		t.Errorf("dir %+v", fi)
	}
	fsys.Groups["systemd-network"] = true
	got, _ = NetworkdKeyAccess(fsys, false, "/etc/dmz/ha", []string{"/etc/dmz/ha/wgha0.key"})
	if len(got) != 0 {
		t.Errorf("setOwner false: %v", got)
	}
}
