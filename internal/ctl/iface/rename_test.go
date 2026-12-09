// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// renameRun runs `iface rename` against root with a fake runner and the given stdin and environment.
func renameRun(t *testing.T, root, stdin string, env map[string]string, run *apply.FakeRunner, argv ...string) (int, string, string) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(stdin), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return env[k]
		},
		Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"iface", "rename"}, argv...))
	return rc, out.String(), errb.String()
}

// secretsDir is the HA directory the rename must never touch.
func secretsDir(t *testing.T, root string) string {
	t.Helper()
	d := filepath.Join(root, "etc/dmz/ha")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func ipLog(run *apply.FakeRunner) []string {
	var l []string
	for _, s := range run.Log {
		if strings.HasPrefix(s, "ip link set") {
			l = append(l, s)
		}
	}
	return l
}

// R-CLI-113: the plan names each NIC, the role, the MAC and the undo line; the three ip commands run in order, down, name, up, per NIC.
func TestRename_RCLI113_PlanAndOrder(t *testing.T) {
	root, _ := bed(t) // wan0 and lan0 are configured, the kernel names are enp1s0 and enp2s0
	run := &apply.FakeRunner{}
	rc, out, e := renameRun(t, root, "", nil, run, "--yes")
	if rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	for _, w := range []string{"enp1s0 -> wan0  (wan, MAC aa:bb:cc:dd:ee:01)", "enp2s0 -> lan0  (lan, MAC aa:bb:cc:dd:ee:02)",
		"undo: ip link set wan0 name enp1s0", "undo: ip link set lan0 name enp2s0", "the .link files are written by the next apply"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	want := []string{"ip link set dev enp1s0 down", "ip link set dev enp1s0 name wan0", "ip link set dev wan0 up",
		"ip link set dev enp2s0 down", "ip link set dev enp2s0 name lan0", "ip link set dev lan0 up"}
	if got := ipLog(run); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("commands\n%v\nwant\n%v", got, want)
	}
	// one role only
	run = &apply.FakeRunner{}
	if rc, _, e := renameRun(t, root, "", nil, run, "--yes", "lan"); rc != 0 || len(ipLog(run)) != 3 || !strings.Contains(ipLog(run)[1], "lan0") {
		t.Errorf("role lan: %d %v %s", rc, ipLog(run), e)
	}
}

// R-CLI-113: --dry-run and an answer of no change nothing; yes on stdin renames.
func TestRename_RCLI113_DryRunChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		argv  []string
		stdin string
		runs  int
		rc    int
	}{
		{"dry-run", []string{"--dry-run"}, "", 0, 0},
		{"dry-run with yes", []string{"--dry-run", "--yes"}, "", 0, 0},
		{"asked, no", nil, "n\n", 0, 1},
		{"asked, nothing typed", nil, "", 0, 1},
		{"asked, yes", nil, "y\n", 6, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := bed(t)
			run := &apply.FakeRunner{}
			rc, out, e := renameRun(t, root, tc.stdin, nil, run, tc.argv...)
			if rc != tc.rc || len(ipLog(run)) != tc.runs {
				t.Errorf("rc %d (want %d), commands %v\n%s\n%s", rc, tc.rc, ipLog(run), out, e)
			}
			if !strings.Contains(out, "enp1s0 -> wan0") {
				t.Errorf("no plan:\n%s", out)
			}
		})
	}
}

// R-CLI-113: refusals change nothing: the target name is another NIC's, the ssh session's NIC, a role whose MAC is on no NIC, an unknown role.
func TestRename_RCLI113_Refusals(t *testing.T) {
	const sshJSON = `[{"ifname":"enp1s0","addr_info":[{"local":"203.0.113.2"}]},{"ifname":"enp2s0","addr_info":[{"local":"192.0.2.1"}]}]`
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
		env   map[string]string
		argv  []string
		want  string
	}{
		{"target name taken", func(t *testing.T, root string) { fakeNIC(t, root, "wan0", "aa:bb:cc:dd:ee:09", "down") }, nil, nil, "another NIC"},
		{"ssh session on the NIC", func(t *testing.T, root string) {}, map[string]string{"SSH_CONNECTION": "10.0.0.9 5555 203.0.113.2 22"}, nil, "carries your ssh session"},
		{"role MAC on no NIC", func(t *testing.T, root string) { os.RemoveAll(filepath.Join(root, "sys/class/net/enp2s0")) }, nil, nil, "no NIC of this box has the MAC"},
		{"unknown role", func(t *testing.T, root string) {}, nil, []string{"nosuch"}, "no role"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := bed(t)
			tc.setup(t, root)
			run := &apply.FakeRunner{}
			run.On(`^ip -j addr show`, apply.Result{Stdout: sshJSON})
			rc, out, e := renameRun(t, root, "y\n", tc.env, run, append([]string{"--yes"}, tc.argv...)...)
			if rc == 0 || !strings.Contains(e, tc.want) || len(ipLog(run)) != 0 {
				t.Errorf("rc %d, commands %v\n%s\n%s", rc, ipLog(run), out, e)
			}
		})
	}
	// the ssh session on a NIC that is not renamed is no obstacle, and neither is the console
	root, _ := bed(t)
	run := &apply.FakeRunner{}
	run.On(`^ip -j addr show`, apply.Result{Stdout: sshJSON})
	if rc, _, e := renameRun(t, root, "", map[string]string{"SSH_CONNECTION": "10.0.0.9 5555 203.0.113.2 22"}, run, "--yes", "lan"); rc != 0 {
		t.Errorf("lan over a session on wan: %d %s", rc, e)
	}
}

// R-CLI-113: once the NICs carry their names a second run is "nothing to rename" and runs no command.
func TestRename_RCLI113_SecondRunNoop(t *testing.T) {
	root, _ := bed(t)
	// the first run renames; the box then shows the new names
	for from, to := range map[string]string{"enp1s0": "wan0", "enp2s0": "lan0"} {
		if err := os.Rename(filepath.Join(root, "sys/class/net", from), filepath.Join(root, "sys/class/net", to)); err != nil {
			t.Fatal(err)
		}
	}
	run := &apply.FakeRunner{}
	rc, out, e := renameRun(t, root, "", nil, run, "--yes")
	if rc != 0 || !strings.Contains(out, "nothing to rename") || len(run.Log) != 0 {
		t.Errorf("%d %v\n%s\n%s", rc, run.Log, out, e)
	}
}

// R-CLI-113: the rename never reads or writes the HA secrets: the files are unreadable and unchanged, and it still succeeds.
func TestRename_RCLI113_NoSecretsTouched(t *testing.T) {
	root, cfg := bed(t)
	d := secretsDir(t, root)
	before, _ := os.ReadFile(cfg)
	run := &apply.FakeRunner{}
	if rc, out, e := renameRun(t, root, "", nil, run, "--yes"); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	if ents, _ := os.ReadDir(d); len(ents) != 0 {
		t.Errorf("the HA directory has files now: %v", ents)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(before) {
		t.Error("the configuration changed")
	}
	for _, s := range run.Log {
		if !strings.HasPrefix(s, "ip ") {
			t.Errorf("a command other than ip: %s", s)
		}
	}
}

// R-CLI-113: when the rename itself fails, the link that was taken down comes back up under its old name, and the run fails.
func TestRename_RCLI113_FailedRenameBringsLinkBackUp(t *testing.T) {
	root, _ := bed(t)
	run := &apply.FakeRunner{Rules: []apply.FakeRule{{Match: regexp.MustCompile(`name wan0`), Answers: []apply.Result{{Err: errors.New("exit status 2")}}}}}
	rc, out, e := renameRun(t, root, "", nil, run, "--yes", "wan")
	want := []string{"ip link set dev enp1s0 down", "ip link set dev enp1s0 name wan0", "ip link set dev enp1s0 up"}
	if rc == 0 || strings.Join(ipLog(run), "|") != strings.Join(want, "|") || !strings.Contains(e, "back up as enp1s0") {
		t.Errorf("rc %d, commands %v\n%s\n%s", rc, ipLog(run), out, e)
	}
}
