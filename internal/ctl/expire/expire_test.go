// SPDX-License-Identifier: GPL-2.0-only

package expire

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
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/dns"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/monitor"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
)

type env struct {
	c         *cli.Ctx
	out, errb *bytes.Buffer
	root, cfg string
	now       time.Time
}

func setup(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{out: &bytes.Buffer{}, errb: &bytes.Buffer{}, root: root, cfg: filepath.Join(root, "gateway.yml"), now: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)}
	run := &apply.FakeRunner{}
	run.On("dnsdist", apply.Result{Stdout: "reloaded: 5 names (0 from leases, 0 lease names ignored), 3 routes\n"})
	e.c = &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.errb, Stdin: strings.NewReader(""), Env: func(k string) string { return map[string]string{"DMZ_ROOT": root}[k] },
		Runner: run, Now: func() time.Time { return e.now }, Ctx: context.Background()}
	b, err := os.ReadFile("../../../reference/examples/gateway-dns.yml")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(e.cfg, b, 0o644)
	nf := filepath.Join(root, "proc/sys/net/netfilter")
	os.MkdirAll(nf, 0o755)
	for _, n := range []string{"nf_conntrack_acct", "nf_conntrack_timestamp"} {
		os.WriteFile(filepath.Join(nf, n), []byte("0"), 0o644)
	}
	oldD, oldL := dns.DataFile, dns.LeasesFile
	dns.DataFile, dns.LeasesFile = filepath.Join(root, "dns-overrides.lua"), filepath.Join(root, "dns-leases.lua")
	t.Cleanup(func() { dns.DataFile, dns.LeasesFile = oldD, oldL })
	return e
}

func (e *env) do(argv ...string) int {
	e.out.Reset()
	e.errb.Reset()
	return cli.Execute(e.c, cli.Root("dmzctl"), append([]string{"-c", e.cfg}, argv...))
}

func (e *env) acct() string {
	b, _ := os.ReadFile(filepath.Join(e.root, "proc/sys/net/netfilter/nf_conntrack_acct"))
	return string(b)
}

// R-CLI-38: at the deadline `expire run` puts monitor mode back to the configured value (off here), says so, and clears the record; before the deadline it
// does nothing.
func TestRun_RCLI38_Monitor(t *testing.T) {
	e := setup(t)
	if rc := e.do("monitor", "on", "--for", "1h"); rc != 0 {
		t.Fatalf("%d %s", rc, e.errb)
	}
	if e.acct() != "1" {
		t.Fatal("monitor on")
	}
	e.now = e.now.Add(59 * time.Minute)
	if rc := e.do("expire", "run"); rc != 0 || e.out.Len() != 0 || e.acct() != "1" {
		t.Fatalf("before the deadline nothing happens: %d %q %s", rc, e.out, e.acct())
	}
	e.do("expire", "list")
	if !strings.Contains(e.out.String(), "monitor") {
		t.Errorf("list: %q", e.out)
	}
	e.now = e.now.Add(2 * time.Minute)
	if rc := e.do("expire", "run"); rc != 0 || !strings.Contains(e.out.String(), "expiry of monitor monitor") || !strings.Contains(e.out.String(), "reverted") {
		t.Fatalf("run: %d %q %q", rc, e.out, e.errb)
	}
	if e.acct() != "0" {
		t.Error("monitor must be off again")
	}
	if e.do("expire", "list"); !strings.Contains(e.out.String(), "no expiry pending") {
		t.Errorf("the record must be gone: %q", e.out)
	}
}

// R-CLI-38: a host override added with --for is listed with its time, and at the deadline `expire run` removes it through `dns override host rm` (file and live
// table); an override changed again before the deadline (an add without --for) keeps no expiry.
func TestRun_RCLI38_DNSHost(t *testing.T) {
	e := setup(t)
	if rc := e.do("dns", "override", "host", "add", "tmp.office.example.net", "10.20.0.9", "--for", "30m"); rc != 0 {
		t.Fatalf("%d %s%s", rc, e.out, e.errb)
	}
	if !strings.Contains(e.out.String(), "the override is removed again: expires in 30m") {
		t.Errorf("add: %q", e.out)
	}
	e.do("dns", "override", "list")
	if !strings.Contains(e.out.String(), "EXPIRES") || !strings.Contains(e.out.String(), "expires in 30m") {
		t.Errorf("list: %q", e.out)
	}
	e.now = e.now.Add(31 * time.Minute)
	if rc := e.do("expire", "run"); rc != 0 || !strings.Contains(e.out.String(), "reverted") {
		t.Fatalf("run: %d %q %q", rc, e.out, e.errb)
	}
	b, _ := os.ReadFile(e.cfg)
	if strings.Contains(string(b), "tmp.office.example.net") {
		t.Error("the override must be gone from gateway.yml")
	}
	data, _ := os.ReadFile(dns.DataFile)
	if strings.Contains(string(data), "tmp.office.example.net") {
		t.Error("and from the live table")
	}
	// a second run has nothing to do; a switch already removed by hand counts as reverted
	if rc := e.do("expire", "run"); rc != 0 || e.out.Len() != 0 {
		t.Errorf("idle run: %d %q", rc, e.out)
	}
	e.do("dns", "override", "host", "add", "keep.office.example.net", "10.20.0.8", "--for", "1h")
	e.do("dns", "override", "host", "rm", "keep.office.example.net")
	e.now = e.now.Add(2 * time.Hour)
	if rc := e.do("expire", "run"); rc != 0 {
		t.Errorf("rm cancels the expiry: %d %q", rc, e.out)
	}
	e.do("dns", "override", "host", "add", "perm.office.example.net", "10.20.0.7", "--for", "1h")
	e.do("dns", "override", "host", "add", "perm.office.example.net", "10.20.0.7")
	if l, _ := (&expiry.Store{Path: filepath.Join(e.root, "var/lib/dmz/expiry.json")}).List(); len(l) != 0 {
		t.Errorf("an add without --for makes it permanent: %v", l)
	}
}

// R-CLI-38: --for on a host override takes a number and m, h or d; a bad value changes nothing.
func TestFor_RCLI38_Refusals(t *testing.T) {
	e := setup(t)
	before, _ := os.ReadFile(e.cfg)
	for _, bad := range []string{"soon", "10s", "0h", "40d"} {
		if rc := e.do("dns", "override", "host", "add", "x.office.example.net", "10.20.0.9", "--for", bad); rc == 0 {
			t.Errorf("--for %s must be refused", bad)
		}
	}
	if after, _ := os.ReadFile(e.cfg); !bytes.Equal(before, after) {
		t.Error("a refused --for must not change gateway.yml")
	}
	if rc := e.do("dns", "override", "host", "add", "x.office.example.net", "10.20.0.9", "--for", "1h", "--dry-run"); rc == 0 {
		t.Error("--for with --dry-run is refused")
	}
}
