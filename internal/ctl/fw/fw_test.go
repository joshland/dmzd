// SPDX-License-Identifier: GPL-2.0-only

package fw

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
)

type env struct {
	t        *testing.T
	root     string
	cfg      string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
}

func newEnv(t *testing.T, example string) *env {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", example))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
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
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"fw"}, args...))
}

func (e *env) data() *config.Map {
	e.t.Helper()
	m, err := cli.LoadConfig(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

func (e *env) dump() string {
	b, _ := os.ReadFile(e.cfg)
	return string(b)
}

func at(m *config.Map, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, ok := v.(*config.Map)
		if !ok {
			return nil
		}
		v, _ = mm.Get(p)
	}
	return v
}

func list(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, e := range l {
		out = append(out, e.(string))
	}
	return out
}

const nftJSON = `{"nftables": [
 {"metainfo": {"version": "1.1.7"}},
 {"table": {"family": "inet", "name": "dmz", "handle": 1}},
 {"chain": {"family": "inet", "table": "dmz", "name": "input", "handle": 1}},
 {"rule": {"family": "inet", "table": "dmz", "chain": "input", "handle": 5, "comment": "lan ssh",
   "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lan0"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
            {"counter": {"packets": 12, "bytes": 960}}, {"accept": null}]}},
 {"rule": {"family": "inet", "table": "dmz", "chain": "input", "handle": 6,
   "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": {"set": [53, 67]}}},
            {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}},
 {"rule": {"family": "inet", "table": "dmz", "chain": "forward", "handle": 9,
   "expr": [{"counter": {"packets": 300, "bytes": 45000}}, {"jump": {"target": "drop_log"}}]}},
 {"rule": {"family": "inet", "table": "dmz", "chain": "forward", "handle": 10,
   "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lan0"}}, {"accept": null}]}},
 {"counter": {"family": "inet", "table": "dmz", "name": "cnt_total", "handle": 20, "packets": 7, "bytes": 700}}
]}`

func TestParseCounters_RCLI13(t *testing.T) {
	doc, err := parseJSON([]byte(nftJSON))
	if err != nil {
		t.Fatal(err)
	}
	rows := ParseCounters(doc)
	if len(rows) != 4 { // the rule without a counter is ignored, the named counter is included
		t.Fatalf("%d rows: %+v", len(rows), rows)
	}
	by := map[int64]Row{}
	for _, r := range rows {
		by[r.Handle] = r
	}
	checks := []struct {
		handle       int64
		text, detail string
	}{
		{5, "lan ssh", "iifname lan0 tcp dport 22 accept"},
		{6, "udp dport {53,67} accept", ""},
		{9, "jump drop_log", ""},
		{20, "named counter cnt_total", ""},
	}
	for _, c := range checks {
		if by[c.handle].Text != c.text || by[c.handle].Detail != c.detail {
			t.Errorf("handle %d: %q / %q, want %q / %q", c.handle, by[c.handle].Text, by[c.handle].Detail, c.text, c.detail)
		}
	}
	var pk []int64
	for _, r := range SortCounters(rows) {
		pk = append(pk, r.Packets)
	}
	if len(pk) != 4 || pk[0] != 300 || pk[1] != 12 || pk[2] != 7 || pk[3] != 0 {
		t.Errorf("order %v", pk)
	}
}

func TestDescribe_RCLI13(t *testing.T) {
	tests := []struct{ expr, want string }{
		{`[{"counter":{"packets":1,"bytes":1}}]`, "(no match)"},
		{`[{"match":{"op":"!=","left":{"ct":{"key":"state"}},"right":"new"}},{"counter":{"packets":1,"bytes":1}},{"drop":null}]`, "ct state != new drop"},
		{`[{"match":{"left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}},{"counter":{"packets":1,"bytes":1}},{"accept":null}]`, "ip saddr 10.0.0.0/8 accept"},
		{`[{"match":{"left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"range":[1000,2000]}}},{"counter":{"packets":1,"bytes":1}},{"goto":{"target":"x"}}]`, "tcp dport 1000-2000 goto x"},
		{`[{"counter":{"packets":1,"bytes":1}},{"log":{"prefix":"dmz-drop: "}}]`, "log 'dmz-drop: '"},
		{`[{"counter":{"packets":1,"bytes":1}},{"log":null}]`, "log"},
		{`[{"match":{"left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"counter":{"packets":1,"bytes":1}},{"masquerade":null}]`, "l4proto {tcp,udp} masquerade"},
		{`[{"match":{"left":{"fib":{"result":"oif"}},"right":false}},{"counter":{"packets":1,"bytes":1}}]`, `{"fib":{"result":"oif"}} False`},
	}
	for _, tc := range tests {
		doc, err := parseJSON([]byte(`{"nftables":[{"rule":{"chain":"c","handle":1,"expr":` + tc.expr + `}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		rows := ParseCounters(doc)
		if len(rows) != 1 || rows[0].Text != tc.want {
			t.Errorf("%s\n got %+v\nwant %q", tc.expr, rows, tc.want)
		}
	}
}

func TestCounters_RCLI25(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	e.run.On(`^nft -j list table inet dmz$`, apply.Result{Stdout: nftJSON})
	tests := []struct {
		args []string
		in   []string
		out  []string
	}{
		{[]string{"counters"}, []string{"lan ssh", "960B", "jump drop_log"}, nil},
		{[]string{"counters", "--nonzero"}, []string{"lan ssh"}, []string{"dport {53,67}"}},
		{[]string{"counters", "--chain", "forward"}, []string{"jump drop_log"}, []string{"lan ssh"}},
	}
	for _, tc := range tests {
		if rc := e.ctl(tc.args...); rc != 0 {
			t.Fatalf("%v: rc %d %s", tc.args, rc, e.err)
		}
		for _, s := range tc.in {
			if !strings.Contains(e.out.String(), s) {
				t.Errorf("%v: missing %q in\n%s", tc.args, s, e.out)
			}
		}
		for _, s := range tc.out {
			if strings.Contains(e.out.String(), s) {
				t.Errorf("%v: unexpected %q in\n%s", tc.args, s, e.out)
			}
		}
	}
	e.ctl("counters")
	want := "CHAIN    PACKETS  BYTES  RULE\n" +
		"forward  300      43.9K  jump drop_log\n" +
		"input    12       960B   lan ssh\n" +
		"-        7        700B   named counter cnt_total\n" +
		"input    0        0B     udp dport {53,67} accept\n"
	if e.out.String() != want {
		t.Errorf("table:\n%s\nwant\n%s", e.out, want)
	}
}

func TestShow_RCLI25(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	e.run.On(`^nft list table inet dmz$`, apply.Result{Stdout: "table inet dmz {\n}\n"})
	e.run.On(`^nft list table ip dmz_nat$`, apply.Result{Stdout: "table ip dmz_nat {\n}\n"})
	if rc := e.ctl("show", "--all"); rc != 0 || e.out.String() != "table inet dmz {\n}\n\ntable ip dmz_nat {\n}\n" {
		t.Errorf("rc %d %q", rc, e.out)
	}
	e.run.On(`^nft list table ip dmz_nat$`, apply.Result{Code: 1})
	if rc := e.ctl("show", "--all"); rc != 0 || e.out.String() != "table inet dmz {\n}\n" {
		t.Errorf("without the NAT table: rc %d %q", rc, e.out)
	}
	e.run.On(`^nft list table inet dmz$`, apply.Result{Code: 1, Stderr: "No such file or directory\n"})
	if rc := e.ctl("show"); rc != 1 || e.err.String() != "dmzctl: nft list table inet dmz failed: No such file or directory (the ruleset may not be loaded)\n" {
		t.Errorf("rc %d %q", rc, e.err)
	}
	e.run.On(`^nft list table inet dmz$`, apply.Result{Code: 1})
	e.ctl("show")
	if !strings.Contains(e.err.String(), "failed: need root? (") {
		t.Errorf("%q", e.err)
	}
	e.run.On(`^nft list table inet dmz$`, apply.Result{Code: 127, Err: os.ErrNotExist})
	if rc := e.ctl("show"); rc != 1 || e.err.String() != "dmzctl: nft: command not found (is the package installed?)\n" {
		t.Errorf("rc %d %q", rc, e.err)
	}
	e.run.On(`^nft -j list table inet dmz$`, apply.Result{Stdout: "not json"})
	if rc := e.ctl("counters"); rc != 1 || !strings.Contains(e.err.String(), "nft returned unreadable JSON") {
		t.Errorf("rc %d %q", rc, e.err)
	}
}

func TestForward_RCLI25(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("forward", "list"); rc != 0 || e.out.String() != "#  PROTO  WAN IP  WAN PORT  TO          TO PORT\n1  tcp    any     443       10.10.0.10  443\n" {
		t.Errorf("rc %d %q", rc, e.out)
	}
	if rc := e.ctl("forward", "add", "--proto", "udp", "--port", "51820", "--to", "10.10.0.12", "--no-apply"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if !strings.HasPrefix(e.out.String(), "forward udp/51820 -> 10.10.0.12:51820\n") {
		t.Errorf("summary %q", e.out)
	}
	pfs, _ := at(e.data(), "firewall", "port_forwards").([]any)
	if len(pfs) != 2 {
		t.Fatalf("%v", pfs)
	}
	last := pfs[1].(*config.Map)
	if strings.Join(keys(last), ",") != "proto,port,to,to_port" {
		t.Errorf("keys %v", keys(last))
	}
	if rc := e.ctl("forward", "rm", "--proto", "udp", "--port", "51820", "--no-apply"); rc != 0 || !strings.HasPrefix(e.out.String(), "removed forward udp/51820\n") {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if rc := e.ctl("forward", "rm", "--proto", "tcp", "--port", "443", "--no-apply"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if at(e.data(), "firewall", "port_forwards") != nil {
		t.Error("empty list kept")
	}
	e.ctl("forward", "list")
	if e.out.String() != "no port forwards\n" {
		t.Errorf("%q", e.out)
	}
}

func keys(m *config.Map) []string {
	var out []string
	for _, k := range m.Keys() {
		out = append(out, k.(string))
	}
	return out
}

func TestForwardErrors_RCLI25(t *testing.T) {
	tests := []struct {
		args []string
		rc   int
		err  string
	}{
		{[]string{"forward", "add", "--proto", "tcp", "--port", "443", "--to", "10.10.0.12"}, 1, "dmzctl: tcp/443 is already forwarded to 10.10.0.10\n"},
		{[]string{"forward", "add", "--proto", "tcp", "--port", "0", "--to", "10.10.0.12"}, 1, "dmzctl: port 0 out of range 1-65535\n"},
		{[]string{"forward", "add", "--proto", "tcp", "--port", "x", "--to", "10.10.0.12"}, 1, "dmzctl: bad port 'x'\n"},
		{[]string{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "nope"}, 1, "dmzctl: bad IPv4 address 'nope'\n"},
		{[]string{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "10.10.0.12", "--to-port", "70000"}, 1, "dmzctl: port 70000 out of range 1-65535\n"},
		{[]string{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "10.10.0.12", "--wan-ip", "q"}, 1, "dmzctl: bad IPv4 address 'q'\n"},
		{[]string{"forward", "add", "--proto", "tcp", "--port", "80", "--to", "172.16.0.5"}, 1, "change rejected, config would be invalid:\n"},
		{[]string{"forward", "rm", "--proto", "udp", "--port", "9"}, 1, "dmzctl: no forward for udp/9\n"},
		{[]string{"forward", "rm", "--proto", "udp", "--port", "9", "--wan-ip", "203.0.113.9"}, 1, "dmzctl: no forward for udp/9 on 203.0.113.9\n"},
		{[]string{"forward", "add", "--proto", "icmp", "--port", "9", "--to", "10.10.0.12"}, 2, "invalid choice: 'icmp'"},
		{[]string{"forward", "add", "--proto", "tcp", "--to", "10.10.0.12"}, 2, "the following arguments are required: --port"},
	}
	for _, tc := range tests {
		e := newEnv(t, "gateway-standalone.yml")
		before := e.dump()
		rc := e.ctl(append(tc.args, "--no-apply")...)
		if rc != tc.rc || !strings.HasPrefix(e.err.String(), tc.err) && !strings.Contains(e.err.String(), tc.err) {
			t.Errorf("%v: rc %d (want %d) stderr %q (want %q)", tc.args, rc, tc.rc, e.err, tc.err)
		}
		if e.dump() != before {
			t.Errorf("%v: config written", tc.args)
		}
	}
}

func TestForwardWanIP_RCLI25(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	b, _ := os.ReadFile(e.cfg)
	text := strings.Replace(string(b), "wan:\n", "wan:\n  secondary: [203.0.113.3/29]\n", 1)
	if text == string(b) {
		t.Skip("cannot place a secondary address in the example")
	}
	os.WriteFile(e.cfg, []byte(text), 0o644)
	for _, args := range [][]string{
		{"forward", "add", "--proto", "tcp", "--port", "5201", "--to", "10.10.0.12", "--wan-ip", "203.0.113.3", "--no-apply"},
		{"forward", "add", "--proto", "tcp", "--port", "5201", "--to", "10.10.0.13", "--wan-ip", "203.0.113.2", "--no-apply"},
	} {
		if rc := e.ctl(args...); rc != 0 {
			t.Fatalf("%v: %s", args, e.err)
		}
	}
	if !strings.HasPrefix(e.out.String(), "forward tcp/5201 on 203.0.113.2 -> 10.10.0.13:5201\n") {
		t.Errorf("%q", e.out)
	}
	if rc := e.ctl("forward", "rm", "--proto", "tcp", "--port", "5201", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "tcp/5201 is forwarded on several addresses; say which with --wan-ip") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if rc := e.ctl("forward", "rm", "--proto", "tcp", "--port", "5201", "--wan-ip", "203.0.113.3", "--no-apply"); rc != 0 {
		t.Fatal(e.err.String())
	}
	e.ctl("forward", "list")
	if !strings.Contains(e.out.String(), "203.0.113.2") || strings.Contains(e.out.String(), "203.0.113.3") {
		t.Errorf("%s", e.out)
	}
}

func TestSnat_RCLI25(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	b, _ := os.ReadFile(e.cfg)
	os.WriteFile(e.cfg, []byte(strings.Replace(string(b), "wan:\n", "wan:\n  secondary: [203.0.113.3/29]\n", 1)), 0o644)
	e.ctl("snat", "list")
	if e.out.String() != "no pinned outbound addresses (LAN hosts use the default NAT source)\n" {
		t.Errorf("%q", e.out)
	}
	if rc := e.ctl("snat", "add", "--from", "10.10.0.20", "--wan-ip", "203.0.113.3", "--no-apply"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if !strings.HasPrefix(e.out.String(), "pinned outbound 10.10.0.20/32 -> 203.0.113.3\n") {
		t.Errorf("%q", e.out)
	}
	if !strings.Contains(e.dump(), "- from: 10.10.0.20\n") {
		t.Errorf("from stored with /32:\n%s", e.dump())
	}
	e.ctl("snat", "list")
	if e.out.String() != "#  LAN HOST/NETWORK  OUTBOUND WAN IP\n1  10.10.0.20/32     203.0.113.3\n" {
		t.Errorf("%q", e.out)
	}
	if rc := e.ctl("snat", "add", "--from", "10.10.0.20", "--wan-ip", "203.0.113.3", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "10.10.0.20/32 is already pinned") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if rc := e.ctl("snat", "add", "--from", "10.99.0.1", "--wan-ip", "203.0.113.3", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "change rejected") {
		t.Errorf("outside the LAN: rc %d %q", rc, e.err)
	}
	if rc := e.ctl("snat", "add", "--from", "10.10.0.21/24", "--wan-ip", "203.0.113.3", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "bad address/network '10.10.0.21/24': ") {
		t.Errorf("host bits: rc %d %q", rc, e.err)
	}
	if rc := e.ctl("snat", "rm", "--from", "10.10.0.99", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "10.10.0.99/32 is not pinned") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if rc := e.ctl("snat", "rm", "--from", "10.10.0.20", "--no-apply"); rc != 0 || !strings.HasPrefix(e.out.String(), "unpinned 10.10.0.20/32\n") {
		t.Fatalf("rc %d %q", rc, e.err)
	}
	if at(e.data(), "firewall", "snat") != nil {
		t.Error("empty list kept")
	}
}

func TestRulesetRejected_RCLI6(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	e.run.On(`^nft -c -f -`, apply.Result{Code: 1, Stderr: "Error: syntax error\nmore\n"})
	before := e.dump()
	if rc := e.ctl("forward", "add", "--proto", "tcp", "--port", "80", "--to", "10.10.0.12", "--no-apply"); rc != 1 ||
		e.err.String() != "change rejected, the ruleset it renders does not load:\n  Error: syntax error\n" || e.dump() != before {
		t.Errorf("rc %d %q", rc, e.err)
	}
}
