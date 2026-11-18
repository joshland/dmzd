// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSys builds a /sys/class/net and a /proc/sys/net/ipv6/conf tree for one interface.
func fakeSys(t *testing.T, name string, files map[string]string) (sysnet, proc string) {
	t.Helper()
	root := t.TempDir()
	sysnet, proc = filepath.Join(root, "sys"), filepath.Join(root, "proc")
	for rel, val := range files {
		base := sysnet
		if strings.HasPrefix(rel, "proc/") {
			base = root
		} else {
			rel = name + "/" + rel
		}
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return sysnet, proc
}

// R-WEB-25: each way the interface can lack a link-local address has its own cause, and the ones an admin can fix have the exact commands.
func TestLinkDiag_RWEB25_NamesTheCauseAndTheFix(t *testing.T) {
	up := map[string]string{"flags": "0x1003", "carrier": "1", "operstate": "up"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range up {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		cause string
		fix   []string
	}{
		{"down", with(map[string]string{"flags": "0x1002"}), "the interface is down", []string{"sudo ip link set ens19 up"}},
		{"nocarrier", with(map[string]string{"carrier": "0"}), "no link", nil},
		{"disabled", with(map[string]string{"proc/ens19/disable_ipv6": "1"}), "IPv6 is disabled on it", []string{"sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=0"}},
		{"disabled-all", with(map[string]string{"proc/ens19/disable_ipv6": "0", "proc/all/disable_ipv6": "1"}), "IPv6 is disabled on it", []string{"sudo sysctl -w net.ipv6.conf.all.disable_ipv6=0"}},
		{"genoff", with(map[string]string{"proc/ens19/addr_gen_mode": "1"}), "address generation is off", []string{
			"sudo sysctl -w net.ipv6.conf.ens19.addr_gen_mode=0", "sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=1", "sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=0"}},
		{"pending", with(nil), "still checking", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sysnet, proc := fakeSys(t, "ens19", tc.files)
			d := diagnoseLink(sysnet, proc, "ens19")
			if d == nil || !strings.Contains(d.Cause, tc.cause) {
				t.Fatalf("cause = %+v, want it to contain %q", d, tc.cause)
			}
			if strings.Join(d.Fix, "|") != strings.Join(tc.fix, "|") {
				t.Errorf("fix = %q, want %q", d.Fix, tc.fix)
			}
			if !strings.Contains(d.Error(), "ens19") {
				t.Errorf("the text names no interface: %s", d.Error())
			}
			for _, f := range tc.fix {
				if !strings.Contains(d.Error(), f) {
					t.Errorf("the text does not carry the command %q: %s", f, d.Error())
				}
			}
		})
	}
	if d := diagnoseLink(t.TempDir(), t.TempDir(), "nope0"); d == nil || !strings.Contains(d.Cause, "no such interface") {
		t.Errorf("missing interface: %+v", d)
	}
}
