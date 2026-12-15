// SPDX-License-Identifier: GPL-2.0-only

package webuser

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
)

// R-SEC-50: `dmzctl web user` takes the password from a terminal only (typed twice, never an argument), refuses a short one, keeps the role, never
// prints a hash, and passwd and remove act on the named user.
func TestWebUser_RSEC50_AddPasswdRemoveList(t *testing.T) {
	root := t.TempDir()
	tty, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	oldTerm, oldRead := secret.IsTerminal, secret.ReadHidden
	t.Cleanup(func() { secret.IsTerminal, secret.ReadHidden = oldTerm, oldRead })
	terminal := true
	secret.IsTerminal = func(*os.File) bool { return terminal }
	typed := "correct horse battery"
	secret.ReadHidden = func(*os.File) (string, error) { return typed, nil }

	run := func(args ...string) (int, string, string) {
		var errb bytes.Buffer
		c := &cli.Ctx{Prog: "dmzctl", Stdout: tty, Stderr: &errb, Stdin: tty, Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		}, Now: func() time.Time { return time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) }}
		off, _ := tty.Seek(0, 1)
		code := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"web", "user"}, args...))
		out := make([]byte, 4096)
		n, _ := tty.ReadAt(out, off)
		return code, string(out[:n]), errb.String()
	}
	store := &webauth.Store{Path: filepath.Join(root, strings.TrimPrefix(webauth.UsersPath, "/"))}

	if code, _, _ := run("add", "alex", "--role", "read"); code != 0 {
		t.Fatal("add")
	}
	if u, ok, _ := store.Get("alex"); !ok || u.Role != "read" || !webauth.CheckPassword(u.Hash, typed) {
		t.Fatalf("stored %+v", u)
	}
	if code, _, e := run("add", "alex"); code == 0 || !strings.Contains(e, "exists") {
		t.Errorf("a second add: %d %q", code, e)
	}
	if code, _, _ := run("add", "sam", "--role", "admin"); code == 0 {
		t.Error("role admin accepted")
	}
	typed = "short"
	if code, _, e := run("add", "sam"); code == 0 || !strings.Contains(e, "at least 10") {
		t.Errorf("a short password: %d %q", code, e)
	}
	terminal = false
	typed = "another long password"
	if code, _, e := run("passwd", "alex"); code == 0 || !strings.Contains(e, "terminal") {
		t.Errorf("passwd without a terminal: %d %q", code, e)
	}
	terminal = true
	if code, _, _ := run("passwd", "alex"); code != 0 {
		t.Fatal("passwd")
	}
	if u, _, _ := store.Get("alex"); !webauth.CheckPassword(u.Hash, "another long password") {
		t.Error("the password did not change")
	}
	code, out, _ := run("list", "--json")
	if code != 0 || !strings.Contains(out, `"alex"`) || strings.Contains(out, "pbkdf2") || strings.Contains(out, typed) {
		t.Errorf("list: %d %s", code, out)
	}
	if code, _, _ := run("remove", "alex"); code != 0 {
		t.Fatal("remove")
	}
	if _, ok, _ := store.Get("alex"); ok {
		t.Error("alex is still there")
	}
}
