// SPDX-License-Identifier: GPL-2.0-only

package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/remotecmd"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
)

var now = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

const planted = "S3CRET-VALUE-DO-NOT-COPY"

func example(t *testing.T) string {
	b, err := os.ReadFile("../../../reference/examples/gateway-6in4.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeAt(t *testing.T, root, p, content string) {
	t.Helper()
	full := paths.RP(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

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
		Now: func() time.Time { return now }, Ctx: context.Background()}
	root0 := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"--host"}, Dest: "remote_host", Kind: cli.String}}, Subs: []*cli.Spec{BackupSpec(), RestoreSpec(), UndoSpec()}}
	rc := cli.Execute(c, root0, argv)
	return rc, out.String(), errb.String(), run
}

func TestBackup_RCLI55_CreateListShowPrune(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t))
	if rc, _, e, _ := runIt(t, root, "", "backup", "create", "--reason", "upgrade"); rc != 0 {
		t.Fatalf("create: %s", e)
	}
	rc, out, _, _ := runIt(t, root, "", "backup", "list")
	if rc != 0 || !strings.Contains(out, "NAME") || !strings.Contains(out, "upgrade") || !strings.Contains(out, "20261122T090000Z-upgrade") {
		t.Errorf("list: %d\n%s", rc, out)
	}
	ps, _ := restorepoint.List(root)
	rc, out, _, _ = runIt(t, root, "", "backup", "show", ps[0].Name)
	if rc != 0 || !strings.Contains(out, `"reason": "upgrade"`) || !strings.Contains(out, "secrets_needed") {
		t.Errorf("show: %d\n%s", rc, out)
	}
	if rc, _, _, _ := runIt(t, root, "", "backup", "show", "nope"); rc == 0 {
		t.Error("unknown point")
	}
	if rc, out, _, _ := runIt(t, root, "", "backup", "prune"); rc != 0 || !strings.Contains(out, "pruned 0") {
		t.Errorf("prune: %d %s", rc, out)
	}
}

func TestBackup_RCLI55_CreateFailsLoudly(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, restorepoint.Dir, "a file in the way")
	if rc, _, e, _ := runIt(t, root, "", "backup", "create"); rc == 0 || !strings.Contains(e, "cannot take") {
		t.Errorf("backup create itself must fail: %d %s", rc, e)
	}
}

// R-CLI-55: a failure to take a point never fails an in-process apply.
func TestApply_RCLI55_PointFailureNeverFailsTheApply(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t))
	writeAt(t, root, restorepoint.Dir, "a file in the way")
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: &apply.FakeRunner{},
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		}, Now: func() time.Time { return now }, Ctx: context.Background()}
	if rc := cli.ApplyConfig(c, paths.RP(root, paths.Config), cli.ApplyOpts{}); rc != 0 {
		t.Fatalf("apply failed: %s", errb)
	}
	if !strings.Contains(errb.String(), "could not take the restore point") {
		t.Errorf("one stderr line says so: %q", errb)
	}
}

// R-CLI-55: an in-process apply takes a point named apply before and one named confirm after.
func TestApply_RCLI55_PointsBeforeAndAfter(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t))
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Stdin: strings.NewReader(""), Runner: &apply.FakeRunner{},
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		}, Now: func() time.Time { return now }, Ctx: context.Background()}
	if rc := cli.ApplyConfig(c, paths.RP(root, paths.Config), cli.ApplyOpts{}); rc != 0 {
		t.Fatalf("apply failed: %s", c.Stderr)
	}
	ps, _ := restorepoint.List(root)
	var reasons []string
	for _, p := range ps {
		reasons = append(reasons, p.Reason)
	}
	if strings.Join(reasons, ",") != "apply,confirm" {
		t.Errorf("points %v", reasons)
	}
	// a check run and an Unconfirmed, NoPoint run (the takeover) take none
	root2 := t.TempDir()
	writeAt(t, root2, paths.Config, example(t))
	c.Env = func(k string) string {
		if k == "DMZ_ROOT" {
			return root2
		}
		return ""
	}
	if rc := cli.ApplyConfig(c, paths.RP(root2, paths.Config), cli.ApplyOpts{NoPoint: true, Unconfirmed: true}); rc != 0 {
		t.Fatalf("apply failed: %s", c.Stderr)
	}
	if ps, _ := restorepoint.List(root2); len(ps) != 0 {
		t.Errorf("the takeover's apply takes no point: %v", ps)
	}
}

// R-CLI-56: the restore refuses a managed box and names Terraform state.
func TestRestore_RCLI56_RefusesOnAManagedBox(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t))
	p, _ := restorepoint.Take(root, "confirm", now, restorepoint.Options{})
	_ = managed.Write(root, now)
	rc, _, e, _ := runIt(t, root, "", "restore", p.Name, "--yes")
	if rc == 0 || !strings.Contains(e, "Terraform-managed") || !strings.Contains(e, "Terraform state is the recovery") {
		t.Errorf("rc %d: %s", rc, e)
	}
}

// R-CLI-56: an invalid point is refused before anything changes.
func TestRestore_RCLI56_RefusesAnInvalidPoint(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, "not: [valid")
	p, err := restorepoint.Take(root, "confirm", now, restorepoint.Options{})
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, root, paths.Config, example(t))
	rc, _, e, _ := runIt(t, root, "", "restore", p.Name, "--yes")
	if rc == 0 || !strings.Contains(e, "not valid") {
		t.Errorf("rc %d: %s", rc, e)
	}
	b, _ := os.ReadFile(paths.RP(root, paths.Config))
	if string(b) != example(t) {
		t.Error("gateway.yml changed")
	}
	if rc, _, _, _ := runIt(t, root, "", "restore", "--yes"); rc == 0 {
		t.Error("a restore needs a point or --last-good")
	}
	if rc, _, e, _ := runIt(t, t.TempDir(), "", "restore", "--last-good", "--yes"); rc == 0 || !strings.Contains(e, "no last good") {
		t.Errorf("no confirm point yet: %d %s", rc, e)
	}
}

// R-CLI-56: the restore shows the diff and the missing secrets, asks, takes a pre-restore point, applies and says which secrets to supply.
func TestRestore_RCLI56_ShowsAsksAppliesAndNamesSecrets(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t)+"\n# marker-in-the-point\n")
	writeAt(t, root, "/etc/dmz/ha/vrrp.secret", planted)
	p, err := restorepoint.Take(root, "confirm", now.Add(-time.Hour), restorepoint.Options{})
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, root, paths.Config, example(t))
	// answer no: nothing changes
	rc, out, _, _ := runIt(t, root, "n\n", "restore", "--last-good")
	if rc != 1 || !strings.Contains(out, "+# marker-in-the-point") || !strings.Contains(out, "not restored") {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	if b, _ := os.ReadFile(paths.RP(root, paths.Config)); strings.Contains(string(b), "marker-in-the-point") {
		t.Fatal("restored although the answer was no")
	}
	// answer yes: applied, a pre-restore point exists
	rc, out, e, _ := runIt(t, root, "y\n", "restore", p.Name)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, out, e)
	}
	if b, _ := os.ReadFile(paths.RP(root, paths.Config)); !strings.Contains(string(b), "marker-in-the-point") {
		t.Error("the point's gateway.yml is not in place")
	}
	reasons := ""
	ps, _ := restorepoint.List(root)
	for _, q := range ps {
		reasons += q.Reason + ","
	}
	if !strings.Contains(reasons, "pre-restore") {
		t.Errorf("points %s", reasons)
	}
	if !strings.Contains(out, "dmzctl secret check") {
		t.Errorf("names the secret check:\n%s", out)
	}
}

// R-CLI-56: a restore lists the secrets the point needs that are missing now.
func TestRestore_RCLI56_ListsMissingSecrets(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t))
	p, _ := restorepoint.Take(root, "confirm", now, restorepoint.Options{})
	p.SecretsNeeded = []string{"/etc/dmz/ha/vrrp.secret"}
	c := &cli.Ctx{Env: func(k string) string {
		if k == "DMZ_ROOT" {
			return root
		}
		return ""
	}}
	if got := missingSecrets(c, p); len(got) != 1 {
		t.Errorf("missing %v", got)
	}
	writeAt(t, root, "/etc/dmz/ha/vrrp.secret", planted)
	if got := missingSecrets(c, p); len(got) != 0 {
		t.Errorf("present now: %v", got)
	}
}

// R-CLI-56: a restore and an apply exclude each other (R-APPLY-54).
func TestRestore_RCLI56_RefusesWhileTheApplyLockIsHeld(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t))
	p, _ := restorepoint.Take(root, "confirm", now, restorepoint.Options{})
	release, err := apply.OSFS{Root: root}.Lock(apply.LockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	rc, _, e, _ := runIt(t, root, "", "restore", p.Name, "--yes")
	if rc == 0 || !strings.Contains(e, "another apply is running") {
		t.Errorf("rc %d: %s", rc, e)
	}
	if ps, _ := restorepoint.List(root); len(ps) != 1 {
		t.Errorf("no pre-restore point under a held lock: %d", len(ps))
	}
}

// report-66 (R-CLI-55, R-LINK-5): a restore point that names the NICs differently from the live document (the standalone document after a shared-WAN pair
// conversion: no wan0p underlay, no ha0) is applied with the links renamed back; the same NICs need no rename.
func TestRestore_RCLI55_Report66_RenamesLinksBackWhenThePointNamesThemDifferently(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	resolve := func(b []byte) *model.Model {
		d, err := config.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(d)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	standalone, pair := read("gateway-standalone.yml"), read("gateway-ha-shared-wan.yml")
	if !linksDiffer(pair, resolve(standalone)) {
		t.Error("back from a shared-WAN pair to the standalone document the links must be renamed")
	}
	if linksDiffer(standalone, resolve(standalone)) {
		t.Error("the same document needs no rename")
	}
	if linksDiffer([]byte("not: [yaml"), resolve(standalone)) {
		t.Error("an unreadable live document leaves the decision to the apply's own name check")
	}
}
