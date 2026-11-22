// SPDX-License-Identifier: GPL-2.0-only

package journalcmd

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
)

func runIt(t *testing.T, root string, argv ...string) (int, string, string) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: &apply.FakeRunner{},
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, argv)
	return rc, out.String(), errb.String()
}

func TestJournalCmd_RLOG12_OnShowOff(t *testing.T) {
	root := t.TempDir()
	if rc, out, _ := runIt(t, root, "journal", "status"); rc != 0 || !strings.Contains(out, "journal: off") {
		t.Fatalf("status off: %d %q", rc, out)
	}
	if rc, out, _ := runIt(t, root, "journal", "show"); rc != 0 || !strings.Contains(out, "empty and off") {
		t.Fatalf("show empty: %d %q", rc, out)
	}
	if rc, _, e := runIt(t, root, "journal", "on"); rc != 0 || !journal.Enabled(root, nil) {
		t.Fatalf("on: %d %s", rc, e)
	}
	// the `journal on` run itself was not yet on when it started; the next runs are recorded
	runIt(t, root, "journal", "status")
	rc, out, _ := runIt(t, root, "journal", "show", "--since", "1h")
	if rc != 0 || !strings.Contains(out, "start dmzctl journal status") || !strings.Contains(out, "end   dmzctl exit 0") {
		t.Fatalf("show: %d\n%s", rc, out)
	}
	if rc, out, _ := runIt(t, root, "journal", "show", "--json"); rc != 0 || !strings.HasPrefix(out, "{") {
		t.Errorf("json: %q", out)
	}
	if rc, _, e := runIt(t, root, "journal", "show", "--since", "yesterday"); rc != 1 || !strings.Contains(e, "a duration") {
		t.Errorf("bad since: %d %q", rc, e)
	}
	if rc, _, _ := runIt(t, root, "journal", "off"); rc != 0 || journal.Enabled(root, nil) {
		t.Errorf("off: %d", rc)
	}
}

func TestJournalCmd_RLOG12_SwitchNeedsRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 1000 }
	defer func() { geteuid = old }()
	for _, sub := range []string{"on", "off"} {
		rc, _, e := runIt(t, "", "journal", sub)
		if rc != 1 || !strings.Contains(e, "sudo dmzctl journal "+sub) {
			t.Errorf("%s as a user: %d %q", sub, rc, e)
		}
	}
}
