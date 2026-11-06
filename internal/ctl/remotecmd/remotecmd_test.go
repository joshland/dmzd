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
