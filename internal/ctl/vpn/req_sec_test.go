// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-SEC-22. TestSEC_RSEC22_KeyRotateDeletesPrev: `vpn key rotate` deletes private.key.prev once the new key is live, --keep-old keeps it,
// and --no-apply keeps it and says to delete it.
func TestSEC_RSEC22_KeyRotateDeletesPrev(t *testing.T) {
	tests := []struct {
		name     string
		extra    []string
		wantPrev bool
		wantSays string
	}{
		{"default deletes", nil, false, "removed "},
		{"keep-old keeps", []string{"--keep-old"}, true, ""},
		{"no-apply keeps and says so", []string{"--no-apply"}, true, "delete "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "gateway-ha-vpn.yml")
			e.wgGen()
			args := append([]string{"vpn", "key", "rotate", "wgr0", "--force"}, tc.extra...)
			rc, out, errs := e.run(args...)
			if rc != 0 {
				t.Fatalf("rc=%d\n%s\n%s", rc, out, errs)
			}
			_, err := os.Stat(filepath.Join(e.root, "etc/dmz/wg/wgr0/private.key.prev"))
			if tc.wantPrev != (err == nil) {
				t.Errorf("private.key.prev exists=%v, want %v", err == nil, tc.wantPrev)
			}
			if tc.wantSays != "" && !strings.Contains(out, tc.wantSays) {
				t.Errorf("output lacks %q:\n%s", tc.wantSays, out)
			}
			if tc.wantSays == "" && (strings.Contains(out, "removed ") || strings.Contains(out, "delete ")) {
				t.Errorf("--keep-old mentions deletion:\n%s", out)
			}
		})
	}
}

// R-SEC-28. TestSEC_RSEC28_HostFollowsDoubleDash: the user-supplied host of `vpn ping` and `vpn trace` follows `--`, so it is never parsed as an option.
func TestSEC_RSEC28_HostFollowsDoubleDash(t *testing.T) {
	tests := []struct {
		cmd  string
		want string
	}{
		{"ping", "ip netns exec remote ping -c 4 -- 10.10.0.1"},
		{"trace", "ip netns exec remote tracepath -n -- 10.10.0.1"},
	}
	for _, tc := range tests {
		t.Run(tc.cmd, func(t *testing.T) {
			e := newEnv(t, "gateway-ha-vpn.yml")
			e.r.On(`^which traceroute`, apply.Result{Code: 1})
			e.r.On(`^which tracepath`, apply.Result{Stdout: "/usr/bin/tracepath\n"})
			e.run("vpn", tc.cmd, "remote", "10.10.0.1")
			if len(e.r.Ran(tc.want)) == 0 {
				t.Errorf("want %q; log: %v", tc.want, e.r.Log)
			}
		})
	}
}
