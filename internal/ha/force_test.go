// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
)

// R-SW-33 (11.14): the forced takeover releases a held node only while the peer is silent on every path, and says who did it.
func TestForceCmd_RSW33_RefusedWhilePeerIsHeardReleasedWhenSilent(t *testing.T) {
	cases := []struct {
		name   string
		obs    Obs
		wantOK bool
		msg    string
		hold   bool
	}{
		{"peer active", Obs{Peer: peerActive(), VRRP: "BACKUP"}, false, "the peer is heard (active)", true},
		{"peer up on the HA link", Obs{HAPing: true}, false, "(up)", true},
		{"peer on the LAN only", Obs{LANPing: true}, false, "(link_down)", true},
		{"peer on a link-local path only", Obs{LL: []LLState{{Iface: "ens20", Up: true}}}, false, "(link_down)", true},
		{"silent on every path", Obs{}, true, "forced:", false},
	}
	for _, c := range cases {
		m := mk("secondary")
		m.Step(1, c.obs) // a fresh node is held (listening); the observation is the one the command sees
		if !m.Hold {
			t.Fatalf("%s: setup: the node must be held, phase %q", c.name, m.Phase)
		}
		ok, msg := m.ForceCmd(2, "alice")
		if ok != c.wantOK || !strings.Contains(msg, c.msg) || m.Hold != c.hold {
			t.Errorf("%s: ok=%v hold=%v %q, want ok=%v hold=%v ~ %q", c.name, ok, m.Hold, msg, c.wantOK, c.hold, c.msg)
		}
		if c.wantOK && !strings.Contains(m.Reason, "forced takeover by alice") {
			t.Errorf("%s: the reason must say who: %q", c.name, m.Reason)
		}
	}
	m := mk("secondary")
	m.Step(1, Obs{})
	m.release(1, "x")
	if ok, msg := m.ForceCmd(2, "alice"); !ok || !strings.Contains(msg, "not held") {
		t.Errorf("a node that is not held has nothing to release: %v %q", ok, msg)
	}
}

func TestGuard_RSW33_ControlTakeover(t *testing.T) {
	tg := newTestGuard(t, "secondary")
	g := tg.guard
	for _, c := range []struct{ in, want string }{
		{`{"cmd": "takeover"}`, `{"ok": false, "message": "takeover: only the forced takeover exists (\"force\": true)"}`},
	} {
		if got := string(g.Control([]byte(c.in))); got != c.want+"\n" {
			t.Errorf("%s: %q", c.in, got)
		}
	}
	got := string(g.Control([]byte(`{"cmd": "takeover", "force": true, "who": "alice"}`)))
	if !strings.HasPrefix(got, `{"ok": `) || !strings.HasSuffix(got, "\n") {
		t.Errorf("answer: %q", got)
	}
}
