// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
)

func pointReasons(t *testing.T, root string) string {
	t.Helper()
	ps, err := restorepoint.List(root)
	if err != nil {
		t.Fatal(err)
	}
	var r []string
	for _, p := range ps {
		r = append(r, p.Reason)
	}
	return strings.Join(r, ",")
}

// R-CLI-55: a takeover takes a point first (with the NetworkManager unit states), its apply takes none, and the confirm takes the last good.
func TestTakeover_RCLI55_PointBeforeAndConfirmAfter(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("takeover"); rc != 0 {
		t.Fatalf("takeover: rc %d\n%s", rc, e.err)
	}
	if got := pointReasons(t, e.root); got != "takeover" {
		t.Fatalf("points after the takeover: %q (an unconfirmed takeover is not a last good)", got)
	}
	ps, _ := restorepoint.List(e.root)
	if _, ok := ps[0].Files["extra/nm-units.txt"]; !ok {
		t.Errorf("the NetworkManager unit states are in the point: %v", ps[0].Files)
	}
	if _, ok := ps[0].Files["etc/dmz/gateway.yml"]; !ok {
		t.Errorf("gateway.yml is in the point: %v", ps[0].Files)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("confirm: %s", e.err)
	}
	if got := pointReasons(t, e.root); got != "confirm,takeover" && got != "takeover,confirm" { // the fake clock is fixed, so the order is by name
		t.Errorf("points after the confirm: %q", got)
	}
}

// R-CLI-55: a point that cannot be taken never stops the takeover.
func TestTakeover_RCLI55_PointFailureNeverStopsIt(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	if err := os.MkdirAll(filepath.Join(e.root, "var/lib/dmz"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "var/lib/dmz/restore"), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("takeover"); rc != 0 {
		t.Fatalf("takeover must not fail: rc %d\n%s", rc, e.err)
	}
	if !strings.Contains(e.err.String(), "could not take the restore point") {
		t.Errorf("one stderr line says so:\n%s", e.err)
	}
}

// R-CLI-55: `host adopt --write` over an existing gateway.yml takes an install point first.
func TestAdopt_RCLI55_PointBeforeReplacing(t *testing.T) {
	e := newEnv(t)
	e.ctl("adopt", "--write")
	if got := pointReasons(t, e.root); got != "" {
		t.Errorf("a first write replaces nothing: %q", got)
	}
	e.ctl("adopt", "--write", "--force")
	if got := pointReasons(t, e.root); got != "install" {
		t.Errorf("points %q", got)
	}
}
