// SPDX-License-Identifier: GPL-2.0-only

package shaping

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
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/shaping"
)

type env struct {
	t        *testing.T
	root     string
	cfg      string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
	now      time.Time
}

func newEnv(t *testing.T, testdata string) *env {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "render", "testdata", testdata, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, root: root, cfg: cfg, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}, now: time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": e.cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: func() time.Time { return e.now }, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"shaping"}, args...))
}

func (e *env) write(path, content string) {
	e.t.Helper()
	p := filepath.Join(e.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

const (
	cakeEgress  = "qdisc cake 8003: root refcnt 2 bandwidth 40Mbit diffserv3 triple-isolate nat nowash no-ack-filter split-gso rtt 100ms raw overhead 0\n"
	cakeIngress = "qdisc cake 8004: root refcnt 2 bandwidth 450Mbit besteffort dual-dsthost nat nowash ingress no-ack-filter split-gso rtt 100ms raw overhead 0\n"
	mirred      = "filter protocol all pref 10 matchall chain 0\nfilter protocol all pref 10 matchall chain 0 handle 0x1\n  not_in_hw\n\taction order 1: mirred (Egress Redirect to device ifb-wan0) stolen\n"
)

// R-CLI-50. TestStatus_RCLI50_Table: the status line per qdisc state, with and without HA, exit 0 when the node is as it should be and 1 when it is not.
func TestStatus_RCLI50_Table(t *testing.T) {
	for _, tc := range []struct {
		name, testdata, role string
		wan, ifb, filter     string
		rc                   int
		must                 []string
	}{
		{"standalone, all in place", "shaping-standalone", "", cakeEgress, cakeIngress, mirred, 0,
			[]string{"configured:  down 450mbit, up 40mbit, overhead ethernet, nat yes, ack-filter no", "egress:      present, root cake on wan0, bandwidth 40Mbit",
				"ingress:     present, cake on ifb-wan0, bandwidth 450Mbit", "redirect:    present", "no samples yet"}},
		{"standalone, nothing in place", "shaping-standalone", "", "", "", "", 1,
			[]string{"egress:      absent", "not fully in place"}},
		{"standalone, no redirect", "shaping-standalone", "", cakeEgress, cakeIngress, "", 1,
			[]string{"redirect:    absent", "not fully in place"}},
		{"pair, active and shaping", "shaping-vip-ha", "MASTER", cakeEgress, cakeIngress, mirred, 0,
			[]string{"HA role:     MASTER (only the active node shapes)", "egress:      present"}},
		{"pair, standby without shaper", "shaping-vip-ha", "BACKUP", "", "", "", 0,
			[]string{"HA role:     BACKUP", "egress:      absent (as expected: this node is not active)", "redirect:    absent (as expected"}},
		{"pair, standby still shaping", "shaping-vip-ha", "BACKUP", cakeEgress, cakeIngress, mirred, 1,
			[]string{"egress:      present, root cake on wan0, bandwidth 40Mbit (not expected: this node is not active)", "still shapes"}},
		{"pair, active without shaper", "shaping-vip-ha", "MASTER", "", "", "", 1,
			[]string{"HA role:     MASTER", "not fully in place"}},
		{"shared WAN: the underlay", "shaping-shared-ha", "MASTER", cakeEgress, cakeIngress, "action mirred ifb-wan0p", 0,
			[]string{"WAN shaping (CAKE) on wan0p"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.testdata)
			if tc.role != "" {
				e.write(paths.HAStateFile, tc.role+"\n")
			}
			dev := map[string]string{"shaping-shared-ha": "wan0p"}[tc.testdata]
			if dev == "" {
				dev = "wan0"
			}
			e.run.On(`^tc qdisc show dev `+dev+`$`, apply.Result{Stdout: tc.wan})
			e.run.On(`^tc qdisc show dev ifb-`+dev+`$`, apply.Result{Stdout: tc.ifb})
			e.run.On(`^tc filter show dev `+dev+` parent ffff:$`, apply.Result{Stdout: tc.filter})
			if rc := e.ctl("status"); rc != tc.rc {
				t.Errorf("rc = %d, want %d\n%s%s", rc, tc.rc, e.out, e.err)
			}
			for _, w := range tc.must {
				if !strings.Contains(e.out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, e.out)
				}
			}
		})
	}
}

// R-CLI-50. TestStatus_RCLI50_ReadOnly: status runs tc show commands only and changes nothing; with shaping unset it says so and notes a leftover qdisc.
func TestStatus_RCLI50_ReadOnly(t *testing.T) {
	e := newEnv(t, "shaping-standalone")
	e.run.On(`.`, apply.Result{})
	e.ctl("status")
	for _, l := range e.run.Log {
		if !strings.HasPrefix(l, "tc qdisc show") && !strings.HasPrefix(l, "tc filter show") {
			t.Errorf("status ran %q", l)
		}
	}
	b, _ := os.ReadFile(e.cfg)
	if err := os.WriteFile(e.cfg, []byte(strings.Replace(string(b), "  shaping: {down: 450mbit, up: 40mbit}", "", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.Log = nil
	e.run.On(`^tc qdisc show dev wan0$`, apply.Result{Stdout: cakeEgress})
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), "wan.shaping is not set") || !strings.Contains(e.out.String(), "earlier configuration") {
		t.Errorf("rc=%d %s%s", rc, e.out, e.err)
	}
}

// R-CLI-50. TestSample_RCLI50_SeenUpTo: two samples a minute apart give a peak that status shows as "seen up to"; a node without wan.shaping records nothing.
func TestSample_RCLI50_SeenUpTo(t *testing.T) {
	e := newEnv(t, "shaping-standalone")
	e.write("sys/class/net/wan0/statistics/rx_bytes", "1000\n")
	e.write("sys/class/net/wan0/statistics/tx_bytes", "1000\n")
	if rc := e.ctl("sample"); rc != 0 {
		t.Fatalf("sample rc %d %s", rc, e.err)
	}
	e.now = e.now.Add(time.Minute)
	e.write("sys/class/net/wan0/statistics/rx_bytes", "375001000\n") // 375 MB in 60 s = 50 Mbit/s
	e.write("sys/class/net/wan0/statistics/tx_bytes", "37501000\n")  // 5 Mbit/s
	if rc := e.ctl("sample"); rc != 0 {
		t.Fatalf("sample rc %d %s", rc, e.err)
	}
	b, err := os.ReadFile(filepath.Join(e.root, paths.ShapingSeen))
	if err != nil {
		t.Fatal(err)
	}
	if d, u, ok := shaping.Parse(b).Peak(); !ok || d != 50_000_000 || u != 5_000_000 {
		t.Errorf("peak %d %d %v", d, u, ok)
	}
	e.run.On(`.`, apply.Result{})
	e.ctl("status")
	if !strings.Contains(e.out.String(), "seen up to:  down 50mbit, up 5mbit over the last 14 days") {
		t.Errorf("status:\n%s", e.out)
	}
	// without wan.shaping: nothing is written
	os.Remove(filepath.Join(e.root, paths.ShapingSeen))
	cfg, _ := os.ReadFile(e.cfg)
	os.WriteFile(e.cfg, []byte(strings.Replace(string(cfg), "  shaping: {down: 450mbit, up: 40mbit}", "", 1)), 0o644)
	if rc := e.ctl("sample"); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	if _, err := os.Stat(filepath.Join(e.root, paths.ShapingSeen)); err == nil {
		t.Error("sample wrote a state file without wan.shaping")
	}
}
