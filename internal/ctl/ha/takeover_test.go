// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
)

// R-SW-33: `dmzctl ha takeover --force` needs --force, a shared-WAN pair, and a confirmation (--yes skips it); one guard request names who asked.
func TestTakeover_RSW33_Cli(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		stdin  string
		answer string
		rc     int
		out    string // substring of stdout or stderr
		seen   string // the request the guard saw, "" none
	}{
		{"without --force it explains", []string{"takeover"}, "", "", 1, "only exists as an override", ""},
		{"not confirmed", []string{"takeover", "--force"}, "n\n", "", 1, "not confirmed", ""},
		{"empty answer is a no", []string{"takeover", "--force"}, "", "", 1, "not confirmed", ""},
		{"confirmed", []string{"takeover", "--force"}, "yes\n", `{"ok": true, "message": "forced: released"}` + "\n", 0, "forced: released", `{"cmd":"takeover","force":true,"who":"alice"}` + "\n"},
		{"--yes skips the question", []string{"takeover", "--force", "--yes"}, "", `{"ok": true, "message": "forced: released"}` + "\n", 0, "forced: released", `{"cmd":"takeover","force":true,"who":"alice"}` + "\n"},
		{"the guard refuses", []string{"takeover", "--force", "--yes"}, "", `{"ok": false, "message": "refused: the peer is heard (up)"}` + "\n", 1, "refused: the peer is heard", `{"cmd":"takeover","force":true,"who":"alice"}` + "\n"},
	}
	for _, c := range cases {
		e := newEnv(t, "gateway-ha-shared-wan.yml")
		e.stdin, e.user = c.stdin, "alice"
		g := &fakeGuard{}
		if c.answer != "" {
			g.answers = []string{c.answer}
		}
		g.install(t)
		rc := e.ctl(c.args...)
		if rc != c.rc || !strings.Contains(e.out.String()+e.err.String(), c.out) {
			t.Errorf("%s: rc %d out %q err %q", c.name, rc, e.out, e.err)
		}
		got := ""
		if len(g.seen) > 0 {
			got = g.seen[0]
		}
		if got != c.seen {
			t.Errorf("%s: the guard saw %q, want %q", c.name, got, c.seen)
		}
	}
}

func TestTakeover_RSW33_NeedsASharedWanPair(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	g := &fakeGuard{}
	g.install(t)
	if rc := e.ctl("takeover", "--force", "--yes"); rc != 1 || !strings.Contains(e.err.String(), "needs ha.wan.shared") || len(g.seen) != 0 {
		t.Errorf("rc %d %q %q", rc, e.err, g.seen)
	}
}
