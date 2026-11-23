// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

func writeKey(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("x"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func ids(cs []Cond) map[string]string {
	out := map[string]string{}
	for _, c := range cs {
		out[c.ID+"|"+c.Subject] = c.Severity
	}
	return out
}

// AL-WG-1 to 3 (docs/admin/ALERT-CATALOGUE.md): a missing private key is critical, a private key that others can read is critical, a missing public key is a warning.
func TestWGKeyConds(t *testing.T) {
	dir := t.TempDir()
	okPriv := writeKey(t, dir, "ok.priv", 0o600)
	okPub := writeKey(t, dir, "ok.pub", 0o644)
	badPriv := writeKey(t, dir, "bad.priv", 0o640)
	badPub := writeKey(t, dir, "bad.pub", 0o644)
	cases := []struct {
		name string
		ts   []KeyTunnel
		want map[string]string
	}{
		{"healthy", []KeyTunnel{{Name: "a", Private: okPriv, Public: okPub}}, map[string]string{}},
		{"private missing", []KeyTunnel{{Name: "a", Private: filepath.Join(dir, "none"), Public: okPub}},
			map[string]string{"AL-WG-1|a": "critical"}},
		{"private mode", []KeyTunnel{{Name: "a", Private: badPriv, Public: badPub}},
			map[string]string{"AL-WG-2|a": "critical"}},
		{"public missing", []KeyTunnel{{Name: "a", Private: okPriv, Public: filepath.Join(dir, "none")}},
			map[string]string{"AL-WG-3|a": "warning"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ids(WGKeyConds(c.ts))
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s: severity %q, want %q (got %v)", k, got[k], v, got)
				}
			}
		})
	}
}

// AL-HA-11 (Q-HA-8): a difference with the peer, or a peer without the key, is a condition held for KeyDiffHold; agreement, a tunnel with no local key, and an
// unreachable peer are not.
func TestHAKeyConds(t *testing.T) {
	local := map[string]string{"a": "h1", "b": "h2"}
	cases := []struct {
		name    string
		peer    map[string]string
		peerErr error
		want    map[string]string
	}{
		{"agree", map[string]string{"a": "h1", "b": "h2"}, nil, map[string]string{}},
		{"differs", map[string]string{"a": "h1", "b": "XX"}, nil, map[string]string{"AL-HA-11|b": "warning"}},
		{"peer lacks b", map[string]string{"a": "h1"}, nil, map[string]string{"AL-HA-11|b": "warning"}},
		{"peer unreachable", nil, errors.New("refused"), map[string]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs := HAKeyConds([]string{"a", "b", "c"}, local, c.peer, c.peerErr)
			got := ids(cs)
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for _, cond := range cs {
				if cond.For != KeyDiffHold {
					t.Errorf("%s: hold %v, want %v", cond.ID, cond.For, KeyDiffHold)
				}
			}
		})
	}
}

// Through the engine: AL-WG-2 fires at once (a problem with no hold) and resolves when the mode is fixed.
func TestWGKeyAlertThroughEngine(t *testing.T) {
	dir := t.TempDir()
	priv := writeKey(t, dir, "p", 0o640)
	pub := writeKey(t, dir, "q", 0o644)
	rule := func(cur, prev *metrics.Snapshot) []Cond {
		return WGKeyConds([]KeyTunnel{{Name: "s2s-a", Private: priv, Public: pub}})
	}
	e := &Engine{Rules: []Rule{rule}, Node: "n1"}
	now := time.Now()
	e.Eval(&metrics.Snapshot{Time: now})
	firing := e.List(false)
	if len(firing) != 1 || firing[0].ID != "AL-WG-2" || firing[0].State != "firing" {
		t.Fatalf("after a 0640 private key: %+v", firing)
	}
	if err := os.Chmod(priv, 0o600); err != nil {
		t.Fatal(err)
	}
	e.Eval(&metrics.Snapshot{Time: now.Add(time.Minute)})
	if got := e.List(false); len(got) != 0 {
		t.Fatalf("after the fix the alert should resolve: %+v", got)
	}
}

func TestSysctlConds_QCFG4(t *testing.T) {
	act := []sysctl.Active{{Key: "a", Value: 0, Severity: sysctl.SevCritical}, {Key: "b", Value: 1, Severity: sysctl.SevWarning}}
	got := SysctlConds(act)
	if len(got) != 1 || got[0].ID != "AL-SYS-1" || got[0].Subject != "a" || got[0].Severity != "critical" {
		t.Errorf("got %+v", got)
	}
}
