// SPDX-License-Identifier: GPL-2.0-only

package remotecmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

func ctx(out, errb *bytes.Buffer) *cli.Ctx {
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr, c.Ctx = out, errb, context.Background()
	c.Env = func(k string) string { return os.Getenv(k) }
	return c
}

func TestHost_LocalOnlyCommandsSayWhy(t *testing.T) {
	for _, cmd := range []string{"secret", "migrate", "diagram", "setup", "ha"} {
		var o, e bytes.Buffer
		spec := &cli.Spec{Name: cmd}
		a := &cli.Args{Path: []string{"dmzctl", cmd}}
		if code := Run(ctx(&o, &e), "alice@fw", spec, a); code != 1 || !strings.Contains(e.String(), "no remote form") {
			t.Errorf("%s: code %d, stderr %q", cmd, code, e.String())
		}
	}
}

func TestHost_StatusThroughFakeSSH(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\ncat >/dev/null &\nprintf 'HTTP/1.1 200 OK\\r\\nContent-Length: 15\\r\\n\\r\\n{\"version\":\"x\"}'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	var o, e bytes.Buffer
	a := &cli.Args{Path: []string{"dmzctl", "status"}}
	if code := Run(ctx(&o, &e), "fw", &cli.Spec{Name: "status"}, a); code != 0 || !strings.Contains(o.String(), `"version": "x"`) {
		t.Fatalf("code %d out %q err %q", code, o.String(), e.String())
	}
}

// TestConfirmIsTheLocalCommand_RAPPLY53: with remotecmd linked in (as in the real dmzctl), `confirm` is the one command of R-APPLY-53, not the stub that sends a
// local user to --host. Rig run 215 found the stub shadowing it; the unit tests of the cli package alone could not, because they do not link remotecmd.
func TestConfirmIsTheLocalCommand_RAPPLY53(t *testing.T) {
	n := 0
	for _, s := range cli.Root("dmzctl").Subs {
		if s.Name == "confirm" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d commands named confirm, want 1", n)
	}
	var o, e bytes.Buffer
	c := ctx(&o, &e)
	c.Socket = filepath.Join(t.TempDir(), "none.sock")
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"confirm"}); code != 1 || !strings.Contains(e.String(), "daemon is not running") || strings.Contains(e.String(), "remote dmzd") {
		t.Errorf("code %d, stderr %q: want the local command's message", code, e.String())
	}
}
