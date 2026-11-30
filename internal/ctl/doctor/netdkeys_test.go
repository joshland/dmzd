// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// netdRoot is a DMZ_ROOT with a paired HA overlay (the pair key and a pin with the peer's link-local address) and an admin path. The test process owns
// every file; who systemd-network is, is the passwd line: its uid and gid decide which mode class applies, so no chown (and no root) is needed.
func netdRoot(t *testing.T, paired bool, passwd string) string {
	t.Helper()
	root := t.TempDir()
	if paired {
		if _, _, _, err := pairing.LoadOrCreateKey(filepath.Join(root, paths.HAPairKey), rand.New(rand.NewSource(3))); err != nil {
			t.Fatal(err)
		}
		_, peer, _ := pairing.NewKey(rand.New(rand.NewSource(1)))
		if err := pairing.SavePin(filepath.Join(root, paths.HAPeerPin), pairing.Pin{Peer: peer, LL: "fe80::2%ha0"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc/dmz/ha", "etc/dmz/admin", "sys/class/net/wgha0"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"etc/dmz/ha/wgha0.key", "etc/dmz/admin/overlay.key"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("K\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if passwd != "" {
		if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(passwd), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"etc/dmz/ha", "etc/dmz/admin"} {
		if err := os.Chmod(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func netdModel() *model.Model {
	return &model.Model{
		Ha:    &model.Ha{Link: model.Link{Name: "ha0"}, Overlay: &model.LinkOverlay{Iface: "wgha0", Underlay: "ha0", Self: netip.MustParseAddr("fd00::1")}},
		Admin: &model.Admin{Paths: []model.AdminPath{{Name: "lan", Iface: "wgadm-lan"}, {Name: "ha", Iface: "wgadm-ha"}}},
	}
}

func findingsOf(fs []Finding, check string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

// TestDoctor_RDOC10_NetworkdMustReadTheOverlayKeys: report-80. Every directory on the way must be searchable and the key readable for systemd-network's
// uid and groups (the class the kernel picks: owner, group, other), not only the key's own mode; the finding names the fix.
func TestDoctor_RDOC10_NetworkdMustReadTheOverlayKeys(t *testing.T) {
	me, mygid := os.Getuid(), os.Getgid()
	inGroup := fmt.Sprintf("systemd-network:x:99999:%d::/:/usr/bin/nologin\n", mygid) // networkd's group is the files' group
	other := "systemd-network:x:99999:99998::/:/usr/bin/nologin\n"                    // neither owner nor group
	owner := fmt.Sprintf("systemd-network:x:%d:99998::/:/usr/bin/nologin\n", me)      // the owner class
	tests := []struct {
		name   string
		passwd string
		edit   func(root string)
		check  string
		level  Level
		text   []string
	}{
		{"group 0750 dir, 0640 key", inGroup, nil, "ha.overlay-key", OK, []string{"readable by systemd-network"}},
		{"the field: dir 0700", inGroup, func(r string) { os.Chmod(filepath.Join(r, "etc/dmz/ha"), 0o700) }, "ha.overlay-key", Defect,
			[]string{"the directory /etc/dmz/ha (0700", "cannot be traversed", "dmzctl apply", "chmod 0750 /etc/dmz/ha", "networkctl reload", "systemctl restart dmz-ha-overlay-endpoint.service"}},
		{"key 0600", inGroup, func(r string) { os.Chmod(filepath.Join(r, "etc/dmz/ha/wgha0.key"), 0o600) }, "ha.overlay-key", Defect,
			[]string{"the key /etc/dmz/ha/wgha0.key (0600", "cannot be read", "chmod 0640 /etc/dmz/ha/wgha0.key"}},
		{"a parent not searchable", inGroup, func(r string) { os.Chmod(filepath.Join(r, "etc/dmz"), 0o750) }, "ha.overlay-key", OK, nil},
		{"a parent not searchable by other", other, func(r string) { os.Chmod(filepath.Join(r, "etc/dmz"), 0o750) }, "ha.overlay-key", Defect, []string{"the directory /etc/dmz (0750"}},
		{"not in the group", other, nil, "ha.overlay-key", Defect, []string{"/etc/dmz/ha (0750"}},
		{"the owner class", owner, func(r string) { os.Chmod(filepath.Join(r, "etc/dmz/ha"), 0o700) }, "ha.overlay-key", OK, nil},
		{"key missing", inGroup, func(r string) { os.Remove(filepath.Join(r, "etc/dmz/ha/wgha0.key")) }, "ha.overlay-key", Defect, []string{"/etc/dmz/ha/wgha0.key is missing"}},
		{"admin key 0600", inGroup, func(r string) { os.Chmod(filepath.Join(r, "etc/dmz/admin/overlay.key"), 0o600) }, "admin.key", Defect,
			[]string{"WireGuard key of wgadm-lan and wgadm-ha", "chmod 0640 /etc/dmz/admin/overlay.key"}},
		{"admin key readable", inGroup, nil, "admin.key", OK, nil},
		{"unknown user", "", nil, "ha.overlay-key", Warn, []string{"not known"}},
		{"interface present", inGroup, nil, "ha.overlay", OK, []string{"wgha0 is present"}},
		{"interface absent", inGroup, func(r string) { os.Remove(filepath.Join(r, "sys/class/net/wgha0")) }, "ha.overlay", Defect,
			[]string{"paired but wgha0 does not exist", "keepalived does not start", "systemctl restart dmz-ha-overlay-endpoint.service"}},
		{"tmpfiles resets the dir", inGroup, func(r string) {
			os.MkdirAll(filepath.Join(r, "usr/lib/tmpfiles.d"), 0o755)
			os.WriteFile(filepath.Join(r, "usr/lib/tmpfiles.d/dmzd.conf"), []byte("d /etc/dmz/ha 0700 root root -\n"), 0o644)
		}, "ha.overlay-key", Defect, []string{"/usr/lib/tmpfiles.d/dmzd.conf has `d /etc/dmz/ha 0700 root root -`", "every boot", "d /etc/dmz/ha 0750 root systemd-network -"}},
		{"the override in /etc wins", inGroup, func(r string) {
			os.MkdirAll(filepath.Join(r, "usr/lib/tmpfiles.d"), 0o755)
			os.MkdirAll(filepath.Join(r, "etc/tmpfiles.d"), 0o755)
			os.WriteFile(filepath.Join(r, "usr/lib/tmpfiles.d/dmzd.conf"), []byte("d /etc/dmz/ha 0700 root root -\n"), 0o644)
			os.WriteFile(filepath.Join(r, "etc/tmpfiles.d/dmzd.conf"), []byte("d /etc/dmz/ha 0750 root systemd-network -\n"), 0o644)
		}, "ha.overlay-key", OK, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := netdRoot(t, true, tc.passwd)
			if tc.edit != nil {
				tc.edit(root)
			}
			got := findingsOf(checkNetworkdKeys(root, netdModel()), tc.check)
			worst := OK
			var all []string
			for _, f := range got {
				all = append(all, string(f.Level)+": "+f.Text)
				if f.Level == Defect || (f.Level == Warn && worst == OK) {
					worst = f.Level
				}
			}
			if len(got) == 0 || worst != tc.level {
				t.Fatalf("%s: level %s, want %s:\n%s", tc.check, worst, tc.level, strings.Join(all, "\n"))
			}
			for _, w := range tc.text {
				if !strings.Contains(strings.Join(all, "\n"), w) {
					t.Errorf("%q missing in:\n%s", w, strings.Join(all, "\n"))
				}
			}
		})
	}
}

// TestDoctor_RDOC10_UnpairedOverlayIsNotChecked: before `dmzctl ha pair` the overlay is not made (Q-HA-10), so neither its key nor its interface is a
// finding; a node without HA or admin overlay gets no line at all.
func TestDoctor_RDOC10_UnpairedOverlayIsNotChecked(t *testing.T) {
	root := netdRoot(t, false, "systemd-network:x:99999:99998::/:/usr/bin/nologin\n")
	os.Remove(filepath.Join(root, "sys/class/net/wgha0"))
	got := checkNetworkdKeys(root, netdModel())
	if len(findingsOf(got, "ha.overlay-key")) != 0 || len(findingsOf(got, "ha.overlay")) != 0 {
		t.Errorf("unpaired: %+v", got)
	}
	if len(findingsOf(got, "admin.key")) != 1 {
		t.Errorf("the admin key is checked without HA pairing: %+v", got)
	}
	if got := checkNetworkdKeys(root, &model.Model{}); got != nil {
		t.Errorf("no overlay: %+v", got)
	}
}
