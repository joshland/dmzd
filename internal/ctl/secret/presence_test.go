// SPDX-License-Identifier: GPL-2.0-only

package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// TestSecretCheck_RAI8_SameAnswerAsTheAPI : `secret check --json` carries the presence fields of GET /v1/secrets (set, size_class, mtime), built by the same function,
// and nothing of the content.
func TestSecretCheck_RAI8_SameAnswerAsTheAPI(t *testing.T) {
	dir := t.TempDir()
	okF := filepath.Join(dir, "ok")
	if err := os.WriteFile(okF, []byte("PRESENCE-MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone")
	cfg := filepath.Join(dir, "g.yml")
	if err := os.WriteFile(cfg, []byte("ha:\n  auth_pass_file: "+okF+"\n  sync_key_file: "+gone+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, nil, cfg, "check", "--json")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(out, "PRESENCE-MARKER") {
		t.Fatal("content printed")
	}
	var rows []Row
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("%v\n%s", err, out)
	}
	want := secretfiles.PresenceOf(secretfiles.Ref{Key: "ha.auth_pass_file", Path: okF}, okF)
	if !rows[0].Set || rows[0].SizeClass != want.SizeClass || rows[0].MTime != want.MTime || rows[0].SizeClass != "short" {
		t.Errorf("present row: %+v want %+v", rows[0], want)
	}
	if rows[1].Set || rows[1].SizeClass != "none" || rows[1].MTime != "" {
		t.Errorf("absent row: %+v", rows[1])
	}
}

// TestSecretCheck_RAI8_PrintPresence : the remote form prints the presence list as the local check prints its rows, exits 1 when a secret is not in place, and
// holds nothing but the documented fields.
func TestSecretCheck_RAI8_PrintPresence(t *testing.T) {
	list := []secretfiles.Presence{
		{Key: "ha.auth_pass_file", Path: "/etc/dmz/ha/vrrp.secret", Kind: "hex", Purpose: "VRRP", Set: true, Status: "ok", SizeClass: "short", MTime: "2026-11-19T10:00:00Z"},
		{Key: "ha.sync_key_file", Path: "/etc/dmz/ha/sync.key", Kind: "hex", Purpose: "sync", Status: "missing", SizeClass: "none"},
	}
	var o, e bytes.Buffer
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &o, Stderr: &e, Ctx: context.Background()}
	if code := PrintPresence(c, list, false); code != 1 {
		t.Errorf("exit %d", code)
	}
	for _, want := range []string{"OK", "MISSING", "set=true", "set=false", "short", "none", "2026-11-19T10:00:00Z"} {
		if !strings.Contains(o.String(), want) {
			t.Errorf("lacks %q:\n%s", want, o.String())
		}
	}
	o.Reset()
	if code := PrintPresence(c, list[:1], true); code != 0 {
		t.Errorf("exit %d", code)
	}
	var back []map[string]any
	if err := json.Unmarshal(o.Bytes(), &back); err != nil || len(back) != 1 || back[0]["set"] != true {
		t.Errorf("%v %s", err, o.String())
	}
}
