// SPDX-License-Identifier: GPL-2.0-only

package route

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
)

const base = `schema_version: 2
hostname: fw
wan: {match: {name: eth0}, name: wan0, mode: gateway, address: 203.0.113.2/29, gateway: 203.0.113.1}
lan: {match: {name: eth1}, name: lan0, address: 10.20.0.2/24, dhcp: {enabled: false}}
firewall: {lan_to_wan: allow}
`

type env struct {
	t        *testing.T
	root     string
	cfg      string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
}

func newEnv(t *testing.T, doc string) *env {
	t.Helper()
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, root: root, cfg: cfg, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": e.cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: time.Now, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"route"}, args...))
}

func (e *env) file() string {
	b, _ := os.ReadFile(e.cfg)
	return string(b)
}

// R-CLI-119 (Q-RT-4): add, list and rm edit routes: through the edit path; the validator's route checks run before anything is written.
func TestRoute_RCLI119_AddListRm(t *testing.T) {
	e := newEnv(t, base)
	if rc := e.ctl("list"); rc != 0 || !strings.Contains(e.out.String(), "no static routes") {
		t.Fatalf("rc %d: %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("add", "10.30.0.0/16", "10.20.0.254", "--name", "branch", "--metric", "50", "--no-apply"); rc != 0 {
		t.Fatalf("add: rc %d: %s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "added the route to 10.30.0.0/16 via 10.20.0.254") {
		t.Errorf("summary: %s", e.out)
	}
	f := e.file()
	for _, w := range []string{"routes:", "to: 10.30.0.0/16", "via: 10.20.0.254", "metric: 50", "name: branch"} {
		if !strings.Contains(f, w) {
			t.Errorf("the file lacks %q:\n%s", w, f)
		}
	}
	// host bits are dropped
	if rc := e.ctl("add", "10.40.1.7/16", "10.20.0.253", "--no-apply"); rc != 0 || !strings.Contains(e.file(), "to: 10.40.0.0/16") {
		t.Fatalf("add a second: rc %d: %s\n%s", rc, e.err, e.file())
	}
	if rc := e.ctl("list"); rc != 0 {
		t.Fatalf("list: rc %d: %s", rc, e.err)
	}
	lines := strings.Split(strings.TrimSpace(e.out.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "TO") || !strings.Contains(lines[1], "10.30.0.0/16") || !strings.Contains(lines[1], "lan0") ||
		!strings.Contains(lines[1], "50") || !strings.Contains(lines[1], "branch") || !strings.Contains(lines[2], "10.40.0.0/16") {
		t.Errorf("list:\n%s", e.out)
	}
	if rc := e.ctl("rm", "10.30.0.0/16", "--no-apply"); rc != 0 || strings.Contains(e.file(), "10.30.0.0") {
		t.Fatalf("rm: rc %d: %s\n%s", rc, e.err, e.file())
	}
	if rc := e.ctl("rm", "10.40.0.0/16", "--no-apply"); rc != 0 || strings.Contains(e.file(), "routes") {
		t.Fatalf("the last rm removes routes:: rc %d: %s\n%s", rc, e.err, e.file())
	}
}

func TestRoute_RCLI119_Refusals(t *testing.T) {
	withRoute := base + "routes:\n- {to: 10.30.0.0/16, via: 10.20.0.254}\n"
	for _, tc := range []struct {
		name, doc string
		args      []string
		want      string
	}{
		{"the same destination twice", withRoute, []string{"add", "10.30.0.0/16", "10.20.0.250"}, "dmzctl route rm 10.30.0.0/16"},
		{"a next hop on no LAN zone", base, []string{"add", "10.30.0.0/16", "192.0.2.1"}, "change rejected"},
		{"a next hop that is this node", base, []string{"add", "10.30.0.0/16", "10.20.0.2"}, "change rejected"},
		{"a destination that overlaps the LAN", base, []string{"add", "10.20.0.0/25", "10.20.0.254"}, "change rejected"},
		{"not a network", base, []string{"add", "nonsense", "10.20.0.254"}, "is not a network"},
		{"not an address", base, []string{"add", "10.30.0.0/16", "router"}, "is not an address"},
		{"a bad metric", base, []string{"add", "10.30.0.0/16", "10.20.0.254", "--metric", "-1"}, "--metric"},
		{"rm of a route that is not there", withRoute, []string{"rm", "10.99.0.0/16"}, "the routes go to: 10.30.0.0/16"},
		{"rm with no routes", base, []string{"rm", "10.99.0.0/16"}, "there are no static routes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.doc)
			before := e.file()
			if rc := e.ctl(append(tc.args, "--no-apply")...); rc == 0 {
				t.Fatalf("accepted: %s", e.out)
			}
			if !strings.Contains(e.err.String(), tc.want) {
				t.Errorf("stderr lacks %q: %s", tc.want, e.err)
			}
			if e.file() != before {
				t.Error("a refused change writes nothing")
			}
		})
	}
}

// --dry-run shows the change and writes nothing; --live compares with the kernel's table.
func TestRoute_RCLI119_DryRunAndLive(t *testing.T) {
	e := newEnv(t, base+"routes:\n- {to: 10.30.0.0/16, via: 10.20.0.254}\n- {to: 10.40.0.0/16, via: 10.20.0.254}\n- {to: 10.50.0.0/16, via: 10.20.0.254}\n")
	before := e.file()
	if rc := e.ctl("add", "10.60.0.0/16", "10.20.0.254", "--dry-run"); rc != 0 || !strings.Contains(e.out.String(), "+") || e.file() != before {
		t.Fatalf("dry run: rc %d: %s %s", rc, e.out, e.err)
	}
	e.run.On(`^ip -4 -j route show$`, apply.Result{Stdout: `[{"dst":"default","gateway":"203.0.113.1"},{"dst":"10.30.0.0/16","gateway":"10.20.0.254"},{"dst":"10.40.0.0/16","gateway":"10.20.0.9"}]`})
	e.run.On(`^ip -6 -j route show$`, apply.Result{Stdout: `[]`})
	if rc := e.ctl("list", "--live"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	out := e.out.String()
	for _, w := range []string{"KERNEL", "10.30.0.0/16", "yes", "via 10.20.0.9", "missing"} {
		if !strings.Contains(out, w) {
			t.Errorf("list --live lacks %q:\n%s", w, out)
		}
	}
}
