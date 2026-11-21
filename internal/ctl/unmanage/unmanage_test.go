// SPDX-License-Identifier: GPL-2.0-only

package unmanage

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/remotecmd"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

func runIt(t *testing.T, root, stdin string, argv ...string) (int, string, string, *apply.FakeRunner) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	run := &apply.FakeRunner{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(stdin), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: func() time.Time { return time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC) }, Ctx: context.Background()}
	root0 := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"--host"}, Dest: "remote_host", Kind: cli.String}}, Subs: []*cli.Spec{Spec()}}
	rc := cli.Execute(c, root0, argv)
	return rc, out.String(), errb.String(), run
}

func TestUnmanage_RCLI57_ConfirmYesAndRelease(t *testing.T) {
	cases := []struct {
		name, stdin string
		argv        []string
		released    bool
		rc          int
	}{
		{"answer yes", "y\n", []string{"unmanage"}, true, 0},
		{"answer no", "n\n", []string{"unmanage"}, false, 1},
		{"no answer", "", []string{"unmanage"}, false, 1},
		{"--yes", "", []string{"unmanage", "--yes"}, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			_ = managed.Write(root, time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC))
			rc, _, _, _ := runIt(t, root, tc.stdin, tc.argv...)
			m, _ := managed.Read(root)
			if rc != tc.rc || (m == nil) != tc.released {
				t.Errorf("rc %d, marker %v", rc, m)
			}
			r, _ := managed.Released(root)
			if (r != nil) != tc.released {
				t.Errorf("release record %v", r)
			}
			if tc.released && !r.At.Equal(time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)) {
				t.Errorf("recorded %v", r.At)
			}
		})
	}
}

func TestUnmanage_RCLI57_LogsAndNothingToDo(t *testing.T) {
	root := t.TempDir()
	rc, out, _, run := runIt(t, root, "", "unmanage", "--yes")
	if rc != 0 || !strings.Contains(out, "not Terraform-managed") || len(run.Log) != 0 {
		t.Errorf("not managed: %d %q %v", rc, out, run.Log)
	}
	_ = managed.Write(root, time.Now())
	_, _, _, run = runIt(t, root, "", "unmanage", "--yes")
	if len(run.Log) != 1 || !strings.HasPrefix(run.Log[0], "logger") || !strings.Contains(run.Log[0], "released from Terraform") {
		t.Errorf("no log line: %v", run.Log)
	}
}

func TestUnmanage_RCLI57_RefusesThroughTheRemoteTransport(t *testing.T) {
	root := t.TempDir()
	_ = managed.Write(root, time.Now())
	rc, _, errb, _ := runIt(t, root, "y\n", "--host", "fw.example", "unmanage", "--yes")
	if rc == 0 || !strings.Contains(errb, "no remote form") {
		t.Errorf("rc %d, %q", rc, errb)
	}
	if m, _ := managed.Read(root); m == nil {
		t.Error("released through --host")
	}
}

func TestUnmanage_RCLI57_NeedsRootOnARealRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 1000 }
	defer func() { geteuid = old }()
	rc, _, errb, _ := runIt(t, "", "", "unmanage", "--yes")
	if rc == 0 || !strings.Contains(errb, "needs root") {
		t.Errorf("rc %d, %q", rc, errb)
	}
}
