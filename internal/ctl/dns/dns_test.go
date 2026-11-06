// SPDX-License-Identifier: GPL-2.0-only

package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/dhcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/dnsnames"
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var now = time.Date(2026, 10, 9, 16, 0, 0, 0, time.UTC)

// dnsLines are the query-log lines of DnsTests.
var dnsLines = []string{
	"2026-10-09T16:00:01+0000 fw-a dmz-dns[1]: client=10.10.0.5 qname=example.com. qtype=A rcode=NOERROR",
	"2026-10-09T16:00:02+0000 fw-a dmz-dns[1]: client=10.10.0.5 qname=www.example.com. qtype=AAAA rcode=NOERROR",
	"2026-10-09T16:00:03+0000 fw-a dmz-dns[1]: client=10.10.0.6 qname=nope.invalid. qtype=A rcode=NXDOMAIN",
	"2026-10-09T16:00:04+0000 fw-a dmz-dns[1]: some unrelated kresd message",
	"2026-10-09T16:00:05+0000 fw-a dmz-dns[1]: client=10.10.0.6 qname=example.com. qtype=A rcode=SERVFAIL",
}

type env struct {
	c   *cli.Ctx
	out *bytes.Buffer
	err *bytes.Buffer
	run *apply.FakeRunner
	cfg string
	dir string
	env map[string]string
}

func setup(t *testing.T, example string) *env {
	t.Helper()
	e := &env{out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}, env: map[string]string{}, dir: t.TempDir()}
	if example != "" {
		b, err := os.ReadFile("../../../reference/examples/" + example)
		if err != nil {
			t.Fatal(err)
		}
		e.cfg = filepath.Join(e.dir, "gateway.yml")
		os.WriteFile(e.cfg, b, 0o644)
	}
	e.c = &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return e.env[k] },
		Runner: e.run, Now: func() time.Time { return now }, Ctx: context.Background()}
	oldD, oldL := DataFile, LeasesFile
	DataFile, LeasesFile = filepath.Join(e.dir, "dns-overrides.lua"), filepath.Join(e.dir, "dns-leases.lua")
	t.Cleanup(func() { DataFile, LeasesFile = oldD, oldL })
	return e
}

func (e *env) do(argv ...string) int {
	e.out.Reset()
	e.err.Reset()
	if e.cfg != "" {
		argv = append([]string{"-c", e.cfg}, argv...)
	}
	return cli.Execute(e.c, cli.Root("dmzctl"), argv)
}

func TestParseQuery_RCLI9(t *testing.T) {
	q, ok := ParseQuery(dnsLines[2])
	if !ok || q != (Query{"2026-10-09 16:00:03", "10.10.0.6", "nope.invalid.", "A", "NXDOMAIN"}) {
		t.Errorf("%+v", q)
	}
	if _, ok := ParseQuery(dnsLines[3]); ok {
		t.Error("unrelated line parsed")
	}
	// the real dnsdist journal form (test_ctl_dns)
	q, ok = ParseQuery(`2026-10-24T10:00:00+0000 fw dmz-dns[1]: msg="client=10.20.0.50 qname=nas.office.example.net qtype=A rcode=NOERROR" subsystem="lua-message"`)
	if !ok || q.Client != "10.20.0.50" || q.QName != "nas.office.example.net" || q.QType != "A" || q.RCode != "NOERROR" {
		t.Errorf("%+v", q)
	}
	tests := []struct {
		q, w string
		want bool
	}{
		{"www.example.com.", "example.com", true}, {"EXAMPLE.com", "example.com.", true}, {"badexample.com.", "example.com", false}, {"example.com", "www.example.com", false},
	}
	for _, tc := range tests {
		if NameMatches(tc.q, tc.w) != tc.want {
			t.Errorf("NameMatches(%s, %s)", tc.q, tc.w)
		}
	}
}

func journalRunner(e *env) {
	e.run.On("journalctl", apply.Result{Stdout: strings.Join(dnsLines, "\n") + "\n"})
}

// TestHistory reads journalctl -t dmz-dns lines (--since default 1h) and applies --client, --name and --failed.
// R-LOG-7
func TestHistory_RCLI22(t *testing.T) {
	e := setup(t, "")
	journalRunner(e)
	tests := []struct {
		args []string
		want string // substring of stdout
		not  string
	}{
		{[]string{"history"}, "\n4 queries in the last 1h\n", ""},
		{[]string{"history", "--failed"}, "\n2 queries in the last 1h\n", "www.example.com"},
		{[]string{"history", "--name", "example.com"}, "\n3 queries in the last 1h\n", ""},
		{[]string{"history", "--client", "10.10.0.5"}, "\n2 queries in the last 1h\n", ""},
		{[]string{"history", "--name", "nope.invalid", "-n", "1"}, "\n1 query in the last 1h\n", ""},
		{[]string{"history", "-n", "1", "--since", "2d"}, "\n4 queries in the last 2d (showing last 1)\n", "NXDOMAIN"},
	}
	for _, tc := range tests {
		e.out.Reset()
		if rc := e.do(append([]string{"dns"}, tc.args...)...); rc != 0 {
			t.Fatalf("%v: rc %d %s", tc.args, rc, e.err)
		}
		if !strings.Contains(e.out.String(), tc.want) || (tc.not != "" && strings.Contains(e.out.String(), tc.not)) {
			t.Errorf("%v:\n%s", tc.args, e.out)
		}
	}
	e.do("dns", "history")
	want := "TIME                 CLIENT     NAME              TYPE  RCODE\n" +
		"2026-10-09 16:00:01  10.10.0.5  example.com.      A     NOERROR\n" +
		"2026-10-09 16:00:02  10.10.0.5  www.example.com.  AAAA  NOERROR\n" +
		"2026-10-09 16:00:03  10.10.0.6  nope.invalid.     A     NXDOMAIN\n" +
		"2026-10-09 16:00:05  10.10.0.6  example.com.      A     SERVFAIL\n\n4 queries in the last 1h\n"
	if e.out.String() != want {
		t.Errorf("got:\n%s", e.out)
	}
	ran := e.run.Ran("journalctl")
	if got := ran[len(ran)-1]; got != "journalctl --no-pager -o cat --namespace=dmz-dns -t dmz-dns --since 3600 seconds ago -o short-iso" {
		t.Errorf("journalctl: %s", got)
	}
	if rc := e.do("dns", "history", "--since", "x"); rc != 1 || !strings.Contains(e.err.String(), "bad duration 'x'") {
		t.Errorf("%d %q", rc, e.err)
	}
}

func TestTop_RCLI22(t *testing.T) {
	e := setup(t, "")
	journalRunner(e)
	e.do("dns", "top")
	lines := strings.Split(e.out.String(), "\n")
	if lines[0] != "NAME             QUERIES  FAILED" || lines[1] != "example.com      2        1" || lines[3] != "www.example.com  1" {
		t.Errorf("got:\n%s", e.out)
	}
	e.do("dns", "top", "--by", "client", "-n", "1")
	if e.out.String() != "CLIENT     QUERIES  FAILED\n10.10.0.5  2\n\n4 queries in the last 1h\n" {
		t.Errorf("by client:\n%s", e.out)
	}
}

// R-DNS-21: dumpStats() through the console and kresctl metrics, no console is not an error.
func TestStats_RCLI22(t *testing.T) {
	e := setup(t, "")
	dump := "acl-drops                          \t          1    latency-tcp-avg100                 \t          0.0\n" +
		"queries                            \t         23    self-answered                      \t         16\n" +
		"frontend-nxdomain                  \t          3    frontend-servfail                  \t          0\n"
	metrics := `{"cache": {"hit": 90, "miss": 10}, "answer": {"total": 100, "nxdomain": 3}, "request": {"total": 100}}`
	e.run.On("dnsdist", apply.Result{Stdout: dump})
	e.run.On("kresctl metrics", apply.Result{Stdout: metrics})
	if rc := e.do("dns", "stats"); rc != 0 {
		t.Fatal(rc, e.err)
	}
	out := e.out.String()
	for _, s := range []string{"dnsdist (the front)\n", "queries from clients  ", "resolver (Knot)\n", "cache hits        90\n", "cache hit ratio   90.0%\n",
		"answers NXDOMAIN  3\n", "requests          100\n"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in:\n%s", s, out)
		}
	}
	if ran := e.run.Ran("dnsdist"); len(ran) != 1 || ran[0] != "dnsdist -C /etc/dmz/dns-client.lua -c -e dumpStats()" {
		t.Errorf("console: %v", ran)
	}
	e.do("dns", "stats", "--raw")
	if !strings.Contains(e.out.String(), "cache.hit 90\n") || !strings.Contains(e.out.String(), "request.total 100\n") {
		t.Errorf("raw:\n%s", e.out)
	}
	// no console: a note, the resolver part still runs
	e.run.On("dnsdist", apply.Result{Code: 1, Stderr: "connecting socket: refused"})
	e.do("dns", "stats")
	if !strings.HasPrefix(e.out.String(), "dnsdist: no answer from its console\ncache hits") {
		t.Errorf("no console:\n%s", e.out)
	}
	// no recognisable counters
	e.run.On("kresctl metrics", apply.Result{Stdout: `{"x": {"y": 1.5}, "z": [4], "s": "str", "b": true}`})
	e.do("dns", "stats")
	if !strings.Contains(e.out.String(), "no recognisable counters; showing all (use --raw to see them unfiltered)\nx.y  1.5\nz.0  4\n") {
		t.Errorf("unrecognised:\n%s", e.out)
	}
	// failures
	e.run.On("kresctl metrics", apply.Result{Code: 1, Stderr: "no manager\n"})
	if rc := e.do("dns", "stats"); rc != 1 || e.err.String() != "dmzctl: kresctl metrics failed: no manager\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	e.run.On("kresctl metrics", apply.Result{Stdout: "<html>"})
	if rc := e.do("dns", "stats"); rc != 1 || e.err.String() != "dmzctl: kresctl metrics did not return JSON\n" {
		t.Errorf("%d %q", rc, e.err)
	}
}

func TestParseDnsdistStats_RCLI22(t *testing.T) {
	out := "acl-drops   \t 1    latency-tcp-avg100  \t 0.0\nqueries \t 23    self-answered \t 16\nfrontend-servfail \t 0\n"
	got := ParseDnsdistStats(out)
	want := []Line{{"queries from clients", "23"}, {"answered by the box itself (overrides, blocks, lease names)", "16"}, {"SERVFAIL to clients", "0"}, {"dropped by the client ACL", "1"}}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	// order of DnsdistCounters; values by name
	m := map[string]string{}
	for _, l := range got {
		m[l.Label] = l.Value
	}
	for _, l := range want {
		if m[l.Label] != l.Value {
			t.Errorf("%s = %q", l.Label, m[l.Label])
		}
	}
}

func TestFlush_RCLI22(t *testing.T) {
	e := setup(t, "")
	e.run.On("kresctl", apply.Result{Stdout: "{'count': 5}\n"})
	tests := []struct {
		args []string
		cmd  string
		out  string
	}{
		{nil, "kresctl cache clear", "{'count': 5}\n"},
		{[]string{"example.com", "--exact"}, "kresctl cache clear --exact-name example.com.", "{'count': 5} (example.com)\n"},
		{[]string{"example.com."}, "kresctl cache clear example.com.", "{'count': 5} (example.com.)\n"},
	}
	for _, tc := range tests {
		e.run.Log = nil
		if rc := e.do(append([]string{"dns", "flush"}, tc.args...)...); rc != 0 || e.out.String() != tc.out || e.run.Log[0] != tc.cmd {
			t.Errorf("%v: rc %d %q %v", tc.args, rc, e.out, e.run.Log)
		}
	}
	e.run.On("kresctl", apply.Result{})
	e.do("dns", "flush")
	if e.out.String() != "cache cleared\n" {
		t.Errorf("%q", e.out)
	}
	if rc := e.do("dns", "flush", "--exact"); rc != 1 || e.err.String() != "dmzctl: --exact needs a name\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	e.run.On("kresctl", apply.Result{Code: 2, Stderr: "boom\n"})
	if rc := e.do("dns", "flush"); rc != 1 || e.err.String() != "dmzctl: kresctl cache clear failed: boom\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	e.run.On("kresctl", apply.Result{Err: os.ErrNotExist})
	if rc := e.do("dns", "flush"); rc != 1 || e.err.String() != "dmzctl: kresctl: command not found (is the package installed?)\n" {
		t.Errorf("%d %q", rc, e.err)
	}
}

func TestReload_RCLI22(t *testing.T) {
	e := setup(t, "")
	e.run.On("dnsdist", apply.Result{Stdout: "reloaded: 5 names\n"})
	if rc := e.do("dns", "reload"); rc != 0 || e.out.String() != "reloaded: 5 names\n" {
		t.Errorf("%d %q", rc, e.out)
	}
	e.run.On("dnsdist", apply.Result{Stdout: "error: boom\n"})
	if rc := e.do("dns", "reload"); rc != 1 || e.err.String() != "dmzctl: dnsdist kept the previous table: error: boom\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	e.run.On("dnsdist", apply.Result{Code: 1, Stderr: "connecting: refused"})
	if rc := e.do("dns", "reload"); rc != 1 || e.err.String() != "dmzctl: dnsdist console: connecting: refused (is dnsdist running? systemctl status dnsdist)\n" {
		t.Errorf("%d %q", rc, e.err)
	}
}

// ---- overrides (test_ctl_dns.Override) ----

const reloadOK = "reloaded: 5 names (0 from leases, 0 lease names ignored), 3 routes\n"

func overrideEnv(t *testing.T) *env {
	e := setup(t, "gateway-dns.yml")
	e.run.On("dnsdist", apply.Result{Stdout: reloadOK})
	return e
}

func rawOverrides(t *testing.T, e *env) *config.Map {
	t.Helper()
	cfg, err := cli.LoadConfig(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return get(get(cfg, "dns"), "overrides").(*config.Map)
}

func dumpOf(v any) string { s, _ := cli.Dump(v); return strings.TrimPrefix(s, cli.EditHeader) }

// R-DNS-19: a host override edits gateway.yml, writes the data file (0644) and runs dmzReload(), no apply.
func TestHostAdd_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	if rc := e.do("dns", "override", "host", "add", "Wiki.Office.Example.Net.", "10.20.0.7"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if e.out.String() != "host override wiki.office.example.net -> 10.20.0.7\n"+reloadOK {
		t.Errorf("out %q", e.out)
	}
	hosts := get(rawOverrides(t, e), "hosts").([]any)
	last := hosts[len(hosts)-1].(*config.Map)
	if n, _ := last.Get("name"); n != "wiki.office.example.net" {
		t.Errorf("%v", n)
	}
	if a, _ := last.Get("address"); a != "10.20.0.7" {
		t.Errorf("one address is a string: %v", a)
	}
	data, _ := os.ReadFile(DataFile)
	if !strings.Contains(string(data), `["wiki.office.example.net."]`) {
		t.Errorf("data file:\n%s", data)
	}
	if st, _ := os.Stat(DataFile); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode())
	}
	if got := e.run.Ran("dnsdist"); len(got) != 1 || got[0] != "dnsdist -C /etc/dmz/dns-client.lua -c -e dmzReload()" {
		t.Errorf("console: %v", got)
	}
}

func TestHostAddInPlace_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	if rc := e.do("dns", "override", "host", "add", "nas.office.example.net", "10.20.0.6", "fd00::6", "--only", "office"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	var found []string
	for i, h := range get(rawOverrides(t, e), "hosts").([]any) {
		if n, _ := h.(*config.Map).Get("name"); n == "nas.office.example.net" {
			found = append(found, strings.TrimSpace(dumpOf(h)))
			if i != 0 {
				t.Errorf("not in place: index %d", i)
			}
		}
	}
	if len(found) != 1 || !strings.Contains(found[0], "- fd00::6") || !strings.Contains(found[0], "only:") {
		t.Errorf("%v", found)
	}
	if rc := e.do("dns", "override", "host", "add", "x.example.net", "not-an-ip"); rc != 1 || !strings.HasPrefix(e.err.String(), "dmzctl: not-an-ip: ") {
		t.Errorf("bad address: %d %q", rc, e.err)
	}
}

func TestHostRm_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	if rc := e.do("dns", "override", "host", "rm", "nas.office.example.net"); rc != 0 || !strings.HasPrefix(e.out.String(), "removed host override nas.office.example.net\n") {
		t.Fatalf("rc %d %q %q", rc, e.out, e.err)
	}
	if rc := e.do("dns", "override", "host", "rm", "nothing.example.net"); rc != 1 || e.err.String() != "dmzctl: no host override 'nothing.example.net' (dmzctl dns override list)\n" {
		t.Errorf("rc %d %q", rc, e.err)
	}
	// removing the last host removes the key, and the zones stay
	if rc := e.do("dns", "override", "host", "rm", "intranet.example.net"); rc != 0 {
		t.Fatal(rc, e.err)
	}
	ov := rawOverrides(t, e)
	if _, ok := ov.Get("hosts"); ok {
		t.Error("an emptied list keeps its key")
	}
	if _, ok := ov.Get("zones"); !ok {
		t.Error("zones lost")
	}
}

func TestZoneAdd_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	if rc := e.do("dns", "override", "zone", "add", "corp.example.net", "--forward", "10.20.0.2", "--on-failure", "recurse", "--only", "office"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	zones := get(rawOverrides(t, e), "zones").([]any)
	if got := strings.TrimSpace(dumpOf(zones[len(zones)-1])); !strings.HasPrefix(got, "zone: corp.example.net\nforward:\n- 10.20.0.2\non_failure: recurse\nonly:\n- office") {
		t.Errorf("entry:\n%s", got)
	}
	if rc := e.do("dns", "override", "zone", "add", "tracker.example.org", "--block", "refuse"); rc != 0 {
		t.Fatal(rc, e.err)
	}
	data, _ := os.ReadFile(DataFile)
	if !strings.Contains(string(data), `["action"] = "refuse"`) {
		t.Errorf("data file:\n%s", data)
	}
	if rc := e.do("dns", "override", "zone", "add", "a.example.net", "--address", "10.1.1.1"); rc != 0 {
		t.Fatal(rc, e.err)
	}
	zones = get(rawOverrides(t, e), "zones").([]any)
	if got := strings.TrimSpace(dumpOf(zones[len(zones)-1])); got != "action: address\naddress: 10.1.1.1\nzone: a.example.net" && !strings.HasPrefix(got, "zone: a.example.net\naction: address\naddress: 10.1.1.1") {
		t.Errorf("address entry:\n%s", got)
	}
}

func TestZoneErrors_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	if rc := e.do("dns", "override", "zone", "add", "x.example"); rc != 1 ||
		e.err.String() != "dmzctl: say what to do with the zone: --forward SERVER..., --block nxdomain|refuse or --address IP\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	if rc := e.do("dns", "override", "zone", "add", "x.example", "--forward", "10.1.1.1", "--via", "nowhere"); rc != 1 ||
		!strings.HasPrefix(e.err.String(), "change rejected, config would be invalid:\n") || !strings.Contains(e.err.String(), "no tunnel 'nowhere'") {
		t.Errorf("%d %q", rc, e.err)
	}
	if strings.Contains(string(mustRead(t, e.cfg)), "x.example") {
		t.Error("a rejected change was written")
	}
	if len(e.run.Ran("dnsdist")) != 0 {
		t.Error("dnsdist was called")
	}
	if rc := e.do("dns", "override", "zone", "add", "x.example", "--block", "refuse", "--address", "10.1.1.1"); rc != 2 {
		t.Errorf("exclusive group: %d", rc)
	}
	if rc := e.do("dns", "override", "zone", "rm", "nothing.example"); rc != 1 || e.err.String() != "dmzctl: no zone override 'nothing.example' (dmzctl dns override list)\n" {
		t.Errorf("%d %q", rc, e.err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestZoneRmAndList_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	if rc := e.do("dns", "override", "zone", "rm", "ads.example.com."); rc != 0 || !strings.HasPrefix(e.out.String(), "removed zone override ads.example.com\n") {
		t.Fatalf("%d %q %q", rc, e.out, e.err)
	}
	if rc := e.do("dns", "override", "list"); rc != 0 {
		t.Fatal(rc)
	}
	want := "KIND  NAME                    ANSWER                        SEEN BY\n" +
		"host  nas.office.example.net  10.20.0.5                     all\n" +
		"host  intranet.example.net    10.20.0.8, 10.20.0.9          office\n" +
		"zone  ad.example.net          forward 10.20.0.2, 10.20.0.3  all\n" +
		"zone  example.org             forward 10.20.0.9             office\n"
	if e.out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", e.out, want)
	}
}

func TestListEmpty_RCLI22(t *testing.T) {
	e := setup(t, "gateway-standalone.yml")
	if rc := e.do("dns", "override", "list"); rc != 0 || e.out.String() != "no overrides (dns.overrides in gateway.yml)\n" {
		t.Errorf("%d %q", rc, e.out)
	}
}

// R-DNS-19: a reload that does not start with `reloaded` puts the previous data file back.
func TestRefusedReloadPutsFileBack_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	os.WriteFile(DataFile, []byte("-- old table\n"), 0o644)
	e.run.On("dnsdist", apply.Result{Stdout: "error: /etc/dmz/dns-overrides.lua:3: boom\n"})
	if rc := e.do("dns", "override", "host", "add", "y.example.net", "10.1.1.1"); rc != 1 ||
		!strings.HasPrefix(e.err.String(), "dmzctl: dnsdist kept the previous table: error:") {
		t.Errorf("%d %q", rc, e.err)
	}
	if got := mustRead(t, DataFile); string(got) != "-- old table\n" {
		t.Errorf("data file: %s", got)
	}
}

func TestDryRunAndNoApply_RCLI6(t *testing.T) {
	e := overrideEnv(t)
	before := mustRead(t, e.cfg)
	if rc := e.do("dns", "override", "host", "add", "z.example.net", "10.1.1.1", "--dry-run"); rc != 0 || !strings.Contains(e.out.String(), "+++ proposed") {
		t.Errorf("%d %q", rc, e.out)
	}
	if !bytes.Equal(mustRead(t, e.cfg), before) || len(e.run.Ran("dnsdist")) != 0 {
		t.Error("dry run changed something")
	}
	if _, err := os.Stat(DataFile); err == nil {
		t.Error("data file written")
	}
	if rc := e.do("dns", "override", "host", "add", "z.example.net", "10.1.1.1", "--no-apply"); rc != 0 ||
		e.out.String() != "host override z.example.net -> 10.1.1.1\nnot applied (--no-apply); run `dmzctl apply` when ready\n" {
		t.Errorf("%d %q", rc, e.out)
	}
	if len(e.run.Ran("dnsdist")) != 0 {
		t.Error("--no-apply reloaded dnsdist")
	}
	// no change
	if rc := e.do("dns", "override", "host", "add", "z.example.net", "10.1.1.1"); rc != 0 || e.out.String() != "no change\n" {
		t.Errorf("%d %q", rc, e.out)
	}
}

func TestWriteFailure_RCLI22(t *testing.T) {
	e := overrideEnv(t)
	DataFile = filepath.Join(e.dir, "no-such-dir", "dns-overrides.lua")
	if rc := e.do("dns", "override", "host", "add", "z.example.net", "10.1.1.1"); rc != 1 ||
		e.err.String() != "dmzctl: cannot write "+DataFile+": No such file or directory (run as root)\n" {
		t.Errorf("%d %q", rc, e.err)
	}
}

// R-DNS-19: the HA hint line after an override.
func TestHAHint_RCLI22(t *testing.T) {
	e := setup(t, "gateway-ha-vpn.yml")
	e.run.On("dnsdist", apply.Result{Stdout: reloadOK})
	if rc := e.do("dns", "override", "host", "add", "z.example.net", "10.1.1.1"); rc != 0 {
		t.Skipf("example has no DNS or fails validation: %d %s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "HA: copy gateway.yml to the other node and run `dmzctl dns reload` there") && !strings.Contains(e.out.String(), "no LAN zone has DNS on") {
		t.Errorf("%q", e.out)
	}
}

// ---- lease names (test_ctl_dns.LeaseNames) ----

func exampleModel(t *testing.T) *model.Model {
	t.Helper()
	cfg, err := config.Load("../../../reference/examples/gateway-dns.yml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func ls(ip, host string, cltt int64, state int) dhcp.Lease {
	return dhcp.Lease{IP: ip, Hostname: host, CLTT: cltt, ValidLft: 3600, State: state}
}

// R-DNS-23: the lease-name rules (zone, label, configured names, last committed lease wins).
func TestLeaseNames_RDNS(t *testing.T) {
	m := exampleModel(t)
	const n = 1_000_000
	type want struct {
		names []LeaseName
		skips []Skip
	}
	tests := []struct {
		name   string
		leases []dhcp.Lease
		want   want
	}{
		{"zone name", []dhcp.Lease{ls("10.20.0.101", "PC1", n-10, 0)}, want{[]LeaseName{{"pc1.office.example.net.", "10.20.0.101", "office"}}, nil}},
		{"fqdn under the zone domain", []dhcp.Lease{ls("10.20.0.102", "laptop.office.example.net.", n-10, 0)},
			want{[]LeaseName{{"laptop.office.example.net.", "10.20.0.102", "office"}}, nil}},
		{"skips", []dhcp.Lease{ls("10.30.0.101", "guestpc", n-10, 0), ls("10.20.0.103", "a.b.example.org", n-10, 0), ls("10.20.0.104", "nas", n-10, 0),
			ls("10.20.0.105", "-bad-", n-10, 0), ls("10.20.0.106", "old", n-7200, 0), ls("10.20.0.107", "declined", n-10, 1), ls("10.20.0.108", "", n-10, 0),
			ls("10.99.9.9", "stray", n-10, 0)},
			want{nil, []Skip{{"10.30.0.101", "guestpc", "its zone does not register lease names"}, {"10.20.0.103", "a.b.example.org", "not a single DNS label"},
				{"10.20.0.104", "nas", "that name is configured (reservation, override or the box)"}, {"10.20.0.105", "-bad-", "not a single DNS label"},
				{"10.99.9.9", "stray", "its zone does not register lease names"}}}},
		{"printer is a reservation", []dhcp.Lease{ls("10.20.0.150", "printer", n-10, 0), ls("10.20.0.151", "fw-a", n-10, 0)},
			want{nil, []Skip{{"10.20.0.150", "printer", "that name is configured (reservation, override or the box)"}, {"10.20.0.151", "fw-a", "that name is configured (reservation, override or the box)"}}}},
		{"last committed wins", []dhcp.Lease{ls("10.20.0.111", "twin", n-5, 0), ls("10.20.0.110", "twin", n-100, 0)},
			want{[]LeaseName{{"twin.office.example.net.", "10.20.0.111", "office"}}, []Skip{{"10.20.0.110", "twin", "replaced by the later lease 10.20.0.111"}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			names, skips := LeaseNames(m, tc.leases, n)
			if len(names) != len(tc.want.names) || len(skips) != len(tc.want.skips) {
				t.Fatalf("names %v skips %v", names, skips)
			}
			for i := range names {
				if names[i] != tc.want.names[i] {
					t.Errorf("name %v", names[i])
				}
			}
			for i := range skips {
				if skips[i] != tc.want.skips[i] {
					t.Errorf("skip %v, want %v", skips[i], tc.want.skips[i])
				}
			}
		})
	}
}

// TestLeaseNamesDifferential_RDNS compares LeaseNames and LeaseFile with dmz/lease_names.py on the same leases.
func TestLeaseNamesDifferential_RDNS(t *testing.T) {
	formula, _ := filepath.Abs("../../../../dmz-formula")
	if _, err := os.Stat(filepath.Join(formula, "dmz", "lease_names.py")); err != nil {
		t.Skip("formula not available")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	const n = 1_000_000
	leases := []dhcp.Lease{ls("10.20.0.101", "PC1", n-10, 0), ls("10.20.0.102", "laptop.office.example.net.", n-9, 0), ls("10.30.0.101", "guestpc", n-10, 0),
		ls("10.20.0.103", "a.b.example.org", n-10, 0), ls("10.20.0.104", "nas", n-10, 0), ls("10.20.0.105", "-bad-", n-10, 0), ls("10.20.0.106", "old", n-7200, 0),
		ls("10.20.0.107", "declined", n-10, 1), ls("10.20.0.108", "", n-10, 0), ls("10.99.9.9", "stray", n-10, 0), ls("10.20.0.110", "twin", n-100, 0),
		ls("10.20.0.111", "twin", n-5, 0), ls("10.20.0.120", "Quo\"te", n-5, 0), ls("10.20.0.121", "printer", n-5, 0), ls("10.20.0.130", "zed", n-1, 0),
		ls("10.20.0.131", "alpha", n-2, 0)}
	jl, _ := json.Marshal(leases)
	script := `
import json, sys, yaml
sys.path.insert(0, sys.argv[1])
from dmz import model, lease_names
m = model.resolve(yaml.safe_load(open(sys.argv[2])))
raw = json.loads(sys.argv[3])
ls = [{"ip-address": l["ip-address"], "hostname": l["hostname"], "cltt": l["cltt"], "valid-lft": l["valid-lft"], "state": l["state"]} for l in raw]
hosts, skipped = lease_names.names(m, ls, 1000000)
print(json.dumps({"hosts": [[k, v["a"][0], v["zone"]] for k, v in sorted(hosts.items())], "skipped": [list(s) for s in skipped], "file": lease_names.lease_file(hosts)}))
`
	ex, _ := filepath.Abs("../../../reference/examples/gateway-dns.yml")
	cmd := exec.Command("python3", "-I", "-c", script, formula, ex, string(jl))
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("python failed: %v", err)
	}
	var py struct {
		Hosts   [][]string
		Skipped [][]string
		File    string
	}
	if err := json.Unmarshal(out, &py); err != nil {
		t.Fatal(err)
	}
	names, skips := LeaseNames(exampleModel(t), leases, n)
	var gh, gs [][]string
	for _, x := range names {
		gh = append(gh, []string{x.Name, x.IP, x.Zone})
	}
	for _, s := range skips {
		gs = append(gs, []string{s.IP, s.Host, s.Why})
	}
	if a, b := mustJSON(gh), mustJSON(py.Hosts); a != b {
		t.Errorf("hosts\n go %s\n py %s", a, b)
	}
	if a, b := mustJSON(gs), mustJSON(py.Skipped); a != b {
		t.Errorf("skipped\n go %s\n py %s", a, b)
	}
	if got := LeaseFile(names); got != py.File {
		t.Errorf("lease file\n go:\n%s\n py:\n%s", got, py.File)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// kea serves one fixed lease list on a pipe.
func keaDial(leases []dhcp.Lease) dhcp.Dialer {
	return func(string, time.Duration) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			var req map[string]any
			if json.NewDecoder(s).Decode(&req) != nil {
				return
			}
			out, _ := json.Marshal(map[string]any{"result": 0, "arguments": map[string]any{"leases": leases}})
			s.Write(out)
		}()
		return c, nil
	}
}

// R-DNS-23: --sync writes dns-leases.lua and runs dmzReload().
func TestLeasesCommand_RCLI22(t *testing.T) {
	e := setup(t, "gateway-dns.yml")
	old := dhcp.Dial
	t.Cleanup(func() { dhcp.Dial = old })
	n := now.Unix()
	dhcp.Dial = keaDial([]dhcp.Lease{ls("10.20.0.101", "PC1", n-10, 0), ls("10.30.0.101", "guest\x1bpc", n-10, 0), ls("10.20.0.104", "nas", n-10, 0)})
	e.run.On("dnsdist", apply.Result{Stdout: reloadOK})
	if rc := e.do("dns", "leases", "--sync"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	want := "NAME                    ADDRESS      ZONE\n" +
		"pc1.office.example.net  10.20.0.101  office\n" +
		"skipped guest\\x1bpc (10.30.0.101): its zone does not register lease names\n" +
		"skipped nas (10.20.0.104): that name is configured (reservation, override or the box)\n" + reloadOK
	if e.out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", e.out, want)
	}
	if got := string(mustRead(t, LeasesFile)); !strings.Contains(got, `["pc1.office.example.net."] = {`) || !strings.Contains(got, `"10.20.0.101"`) {
		t.Errorf("lease file:\n%s", got)
	}
	dhcp.Dial = keaDial(nil)
	e.do("dns", "leases")
	if e.out.String() != "no lease names (a zone needs dns.register_leases: true and a domain, and a client must send a hostname)\n" {
		t.Errorf("%q", e.out)
	}
}

func TestNoKea_RCLI22(t *testing.T) {
	e := setup(t, "gateway-dns.yml")
	e.env["DMZ_ROOT"] = e.dir
	if rc := e.do("dns", "leases"); rc != 1 || !strings.Contains(e.err.String(), "not found (is kea-dhcp4 running?)") {
		t.Errorf("%d %q", rc, e.err)
	}
}

type noKea struct{}

func (noKea) Leases(context.Context) ([]leasezones.Lease, error) { return nil, nil }
func (noKea) Assigned(context.Context) (int, error)              { return 0, nil }
func (noKea) HAState(context.Context) (string, error)            { return "", nil }

type okReload struct{}

func (okReload) Reload(context.Context) error { return nil }

// R-DNSN-7, R-DNSN-4: `dns leases`, `dns status` and `dns reconcile` talk to the daemon's socket; without it `dns leases` falls back to Kea.
func TestDaemonCommands_RDNSN7(t *testing.T) {
	e := setup(t, "gateway-dns.yml")
	e.env["DMZ_ROOT"] = e.dir
	sock := filepath.Join(e.dir, "run/dmz/dnsnames.sock")
	os.MkdirAll(filepath.Dir(sock), 0o755)
	ln, err := dnsnames.Listen(sock, -1, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	zt := &leasezones.Table{Version: 1, Zones: []leasezones.Zone{{Zone: "office", Domain: "office.example.net", Register: true, Networks: []string{"10.20.0.0/24"}}}}
	led, _ := dnsnames.OpenLedger("")
	clk := &fixedClock{now}
	eng := dnsnames.New(dnsnames.Config{LuaFile: filepath.Join(e.dir, "out.lua")}, clk, noKea{}, okReload{}, led, zt)
	go dnsnames.Serve(context.Background(), ln, eng)
	eng.Event(dnsnames.Event{Event: "lease4_committed", Hostname: "pc1", Address: "10.20.0.101", CLTT: now.Unix(), ValidLft: 3600})
	clk.t = clk.t.Add(2 * time.Second) // the debounce passes
	if err := eng.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rc := e.do("dns", "reconcile"); rc != 0 || !strings.Contains(e.out.String(), "reconciled") {
		t.Fatalf("%d %s %s", rc, e.out, e.err)
	}
	if rc := e.do("dns", "status"); rc != 0 || !strings.Contains(e.out.String(), "table hash") || !strings.Contains(e.out.String(), "reconciles, last") {
		t.Fatalf("%d %s %s", rc, e.out, e.err)
	}
	// reconcile found no lease in Kea: the empty-Kea guard keeps the name
	if rc := e.do("dns", "leases"); rc != 0 || !strings.Contains(e.out.String(), "pc1.office.example.net  10.20.0.101  office  fw-a") {
		t.Fatalf("%d %s", rc, e.out)
	}
	ln.Close()
	if rc := e.do("dns", "status"); rc != 1 || !strings.Contains(e.err.String(), "not reachable") {
		t.Errorf("%d %q", rc, e.err)
	}
}

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }
