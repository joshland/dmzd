// SPDX-License-Identifier: GPL-2.0-only

package monitor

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
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
)

type env struct {
	c         *cli.Ctx
	out, errb *bytes.Buffer
	run       *apply.FakeRunner
	root, cfg string
}

func setup(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{out: &bytes.Buffer{}, errb: &bytes.Buffer{}, run: &apply.FakeRunner{}, root: root, cfg: filepath.Join(root, "gateway.yml")}
	e.c = &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.errb, Stdin: strings.NewReader(""),
		Env: func(k string) string { return map[string]string{"DMZ_ROOT": root}[k] }, Runner: e.run, Now: time.Now, Ctx: context.Background()}
	b, err := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(e.cfg, b, 0o644)
	nf := filepath.Join(root, "proc/sys/net/netfilter")
	os.MkdirAll(nf, 0o755)
	for _, n := range []string{"nf_conntrack_acct", "nf_conntrack_timestamp"} {
		os.WriteFile(filepath.Join(nf, n), []byte("0"), 0o644)
	}
	// the ruleset check of the edit pipeline (R-CLI-6 step 5) loads fine
	return e
}

func (e *env) do(args ...string) int {
	return cli.Execute(e.c, cli.Root("dmzctl"), append([]string{"-c", e.cfg, "monitor"}, args...))
}

func (e *env) sysctl(t *testing.T, n string) string {
	b, err := os.ReadFile(filepath.Join(e.root, "proc/sys/net/netfilter", n))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSwitch_RCLI20(t *testing.T) {
	e := setup(t)
	before, _ := os.ReadFile(e.cfg)
	if code := e.do("on"); code != 0 {
		t.Fatalf("exit %d %s", code, e.errb)
	}
	want := "monitor mode on: conntrack accounting and timestamps enabled (runtime; reset to the configured value on reboot or apply)\ntry: dmzctl conn top | dmzctl conn list | dmzctl conn watch | dmzctl fw counters\n"
	if e.out.String() != want {
		t.Errorf("got %q", e.out)
	}
	if e.sysctl(t, "nf_conntrack_acct") != "1" || e.sysctl(t, "nf_conntrack_timestamp") != "1" {
		t.Error("sysctls not set")
	}
	if b, _ := os.ReadFile(e.cfg); !bytes.Equal(b, before) {
		t.Error("runtime only: config untouched")
	}
	e.out.Reset()
	if code := e.do("off"); code != 0 || e.out.String() != "monitor mode off: conntrack accounting and timestamps disabled (runtime; reset to the configured value on reboot or apply)\n" {
		t.Errorf("%d %q", code, e.out)
	}
	if e.sysctl(t, "nf_conntrack_acct") != "0" {
		t.Error("not off")
	}
}

func TestSwitch_CannotSet_RCLI20(t *testing.T) {
	e := setup(t)
	os.RemoveAll(filepath.Join(e.root, "proc"))
	if code := e.do("on"); code != 1 || e.errb.String() != "dmzctl: cannot set /proc/sys/net/netfilter/nf_conntrack_acct: No such file or directory (need root, and the nf_conntrack module loaded)\n" {
		t.Errorf("%d %q", code, e.errb)
	}
}

func TestPersist_RCLI20(t *testing.T) {
	e := setup(t)
	if code := e.do("on", "--persist", "--no-apply"); code != 0 {
		t.Fatalf("exit %d %s", code, e.errb)
	}
	if !strings.Contains(e.out.String(), "(runtime)\n") || !strings.Contains(e.out.String(), "monitor.detail enabled") || !strings.Contains(e.out.String(), "not applied (--no-apply)") {
		t.Errorf("%q", e.out)
	}
	doc, err := cli.LoadConfig(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	mon, _ := doc.Get("monitor")
	if d, _ := mon.(*config.Map).Get("detail"); d != true {
		t.Errorf("detail %v", d)
	}
	e.out.Reset()
	if code := e.do("off", "--persist", "--no-apply"); code != 0 {
		t.Fatalf("exit %d %s", code, e.errb)
	}
	doc, _ = cli.LoadConfig(e.cfg)
	if _, ok := doc.Get("monitor"); ok {
		t.Error("monitor: key should be gone")
	}
	if !strings.Contains(e.out.String(), "monitor.detail disabled") {
		t.Errorf("%q", e.out)
	}
}

func TestMutate_KeepsOtherMonitorKeys(t *testing.T) {
	cfg := config.NewMap()
	cfg.Set("hostname", "x")
	mon := config.NewMap()
	mon.Set("nflog_group", int64(1))
	mon.Set("detail", true)
	cfg.Set("monitor", mon)
	cfg.Set("wan", "w")
	if s := mutate(cfg, false); s != "monitor.detail disabled" {
		t.Error(s)
	}
	m, _ := cfg.Get("monitor")
	if m.(*config.Map).Len() != 1 || cfg.Len() != 3 {
		t.Errorf("%d %d", m.(*config.Map).Len(), cfg.Len())
	}
	mutate(m.(*config.Map), true) // wrong level on purpose: only exercises Set
	mm := config.NewMap()
	mm.Set("detail", true)
	cfg.Set("monitor", mm)
	mutate(cfg, false)
	if _, ok := cfg.Get("monitor"); ok || cfg.Len() != 2 || cfg.Keys()[0] != "hostname" || cfg.Keys()[1] != "wan" {
		t.Errorf("%v", cfg.Keys())
	}
}

const nftJSON = `{"nftables":[{"metainfo":{"version":"1.1.7"}},
 {"rule":{"chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},{"counter":{"packets":3,"bytes":200}},{"accept":null}]}},
 {"rule":{"chain":"drop_log","handle":6,"expr":[{"counter":{"packets":1,"bytes":1}},{"drop":null}]}},
 {"rule":{"chain":"forward","handle":7,"expr":[{"accept":null}]}},
 {"counter":{"name":"ha_leak","packets":0,"bytes":0}}]}`

func TestCountRules_RCLI19(t *testing.T) {
	n, err := CountRules([]byte(nftJSON))
	if err != nil || n != 2 {
		t.Errorf("%d %v", n, err)
	}
	if _, err := CountRules([]byte("nope")); err == nil {
		t.Error("want an error")
	}
}

func TestStatus_RCLI19(t *testing.T) {
	e := setup(t)
	if code := e.do(); code != 0 {
		t.Fatal(code)
	}
	want := "monitor mode   off\n  conntrack accounting   off\n  conntrack timestamps   off\n  gateway.yml monitor.detail   false\n  rule counters          n/a (need root?)\n"
	if e.out.String() != want {
		t.Errorf("got %q", e.out)
	}
	// on at runtime, config says false, counters and flowtable present, table fill
	SetState(e.c, true)
	os.WriteFile(filepath.Join(e.root, "proc/sys/net/netfilter/nf_conntrack_count"), []byte("10\n"), 0o644)
	os.WriteFile(filepath.Join(e.root, "proc/sys/net/netfilter/nf_conntrack_max"), []byte("1000\n"), 0o644)
	e.run.On(`^nft -j list table inet dmz`, apply.Result{Stdout: nftJSON})
	e.run.On(`^nft list flowtables`, apply.Result{Stdout: "table inet dmz {\n\tflowtable ft {\n"})
	e.out.Reset()
	e.do("status")
	for _, w := range []string{"monitor mode   on\n", "monitor.detail   false   <-- differs from the running state (reboot/apply will reset it)\n", "  rule counters          2 rule(s)\n",
		"  flowtable              active: offloaded flows skip conntrack accounting and rule counters after their first packets\n", "  conntrack table        10 / 1000 (1.0%)\n"} {
		if !strings.Contains(e.out.String(), w) {
			t.Errorf("missing %q in\n%s", w, e.out)
		}
	}
}

func TestStatus_NoModule_NoConfig(t *testing.T) {
	e := setup(t)
	os.RemoveAll(filepath.Join(e.root, "proc"))
	os.Remove(e.cfg)
	if code := e.do(); code != 0 || e.out.String() != "monitor mode   n/a\n  conntrack accounting   n/a\n  conntrack timestamps   n/a\n  rule counters          n/a (need root?)\n" {
		t.Errorf("%d %q", code, e.out)
	}
}

// R-CLI-38: `monitor on --for 2h` records a deadline, the status shows it, `monitor off` (or another `on` without --for) ends it; --for with --persist and a
// bad value are refused before anything changes.
func TestSwitchFor_RCLI38(t *testing.T) {
	e := setup(t)
	if code := e.do("on", "--for", "2h"); code != 0 || !strings.Contains(e.out.String(), "reverts to the configured value: expires in 2h") {
		t.Fatalf("on --for: %d %q %q", code, e.out, e.errb)
	}
	st := expiry.Store{Path: filepath.Join(e.root, "var/lib/dmz/expiry.json")}
	if en, ok := st.Find(expiry.Monitor, "monitor"); !ok || en.Deadline.Sub(en.Set) != 2*time.Hour {
		t.Fatalf("record: %v %v", en, ok)
	}
	e.out.Reset()
	if e.do("status"); !strings.Contains(e.out.String(), "expires in 1h 59m") && !strings.Contains(e.out.String(), "expires in 2h 0m") {
		t.Errorf("status must show the pending expiry: %q", e.out)
	}
	e.out.Reset()
	if code := e.do("off"); code != 0 {
		t.Fatal(code)
	}
	if _, ok := st.Find(expiry.Monitor, "monitor"); ok {
		t.Error("off must end the expiry")
	}
	// on again, then on without --for: permanent until changed
	e.do("on", "--for", "30m")
	e.do("on")
	if _, ok := st.Find(expiry.Monitor, "monitor"); ok {
		t.Error("an on without --for must end an earlier expiry")
	}
	// refusals change nothing
	e.do("off")
	for _, bad := range [][]string{{"on", "--for", "90s"}, {"on", "--for", "2h", "--persist"}} {
		e.errb.Reset()
		if code := e.do(bad...); code == 0 {
			t.Errorf("%v must be refused", bad)
		}
		if e.sysctl(t, "nf_conntrack_acct") != "0" {
			t.Errorf("%v changed the switch before refusing", bad)
		}
		if _, ok := st.Find(expiry.Monitor, "monitor"); ok {
			t.Errorf("%v left a record", bad)
		}
	}
}
