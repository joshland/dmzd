// SPDX-License-Identifier: GPL-2.0-only

package dhcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/kea"
)

var now = time.Date(2026, 10, 9, 16, 0, 0, 0, time.UTC)

// fakeKea answers Kea control commands over a net.Pipe, in two chunks to exercise partial reads (DhcpTests.FakeKea).
type fakeKea struct {
	responses map[string]any
	requests  []map[string]any
}

func (f *fakeKea) dial(path string, _ time.Duration) (net.Conn, error) {
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		var req map[string]any
		if err := json.NewDecoder(srv).Decode(&req); err != nil {
			return
		}
		f.requests = append(f.requests, req)
		resp, ok := f.responses[req["command"].(string)]
		if !ok {
			resp = map[string]any{"result": 2, "text": "unknown command"}
		}
		out, _ := json.Marshal(resp)
		half := len(out) / 2
		srv.Write(out[:half])
		time.Sleep(5 * time.Millisecond)
		srv.Write(out[half:])
	}()
	return cli, nil
}

func lease(ip, mac, host string, state int, cltt int64) map[string]any {
	return map[string]any{"ip-address": ip, "hw-address": mac, "hostname": host, "state": state, "cltt": cltt, "valid-lft": 3600, "subnet-id": 1}
}

func newFake() *fakeKea {
	n := now.Unix()
	return &fakeKea{responses: map[string]any{
		"lease4-get-all": map[string]any{"result": 0, "text": "4 IPv4 lease(s) found.", "arguments": map[string]any{"leases": []any{
			lease("10.10.0.101", "aa:bb:cc:00:00:02", "laptop", 0, n-60),
			lease("10.10.0.100", "aa:bb:cc:00:00:01", "printer", 0, n-60),
			lease("10.10.0.102", "aa:bb:cc:00:00:03", "old", 0, n-99999),
			lease("10.10.0.103", "aa:bb:cc:00:00:04", "bad", 1, n-60),
		}}},
		"status-get": map[string]any{"result": 0, "arguments": map[string]any{"pid": 812, "uptime": 4000, "reload": 3900}},
		"statistic-get-all": map[string]any{"result": 0, "arguments": map[string]any{
			"subnet[1].total-addresses":    []any{[]any{154, "2026-10-09 16:00:00"}},
			"subnet[1].assigned-addresses": []any{[]any{2, "2026-10-09 16:00:00"}},
			"pkt4-ack-sent":                []any{[]any{40, "x"}}, "pkt4-nak-sent": []any{[]any{30, "x"}}}},
		"lease4-del": map[string]any{"result": 0, "text": "IPv4 lease deleted."},
	}}
}

type env struct {
	c      *cli.Ctx
	out    *bytes.Buffer
	err    *bytes.Buffer
	run    *apply.FakeRunner
	kea    *fakeKea
	cfg    string
	envMap map[string]string
}

func setup(t *testing.T, example string) *env {
	t.Helper()
	tmp := t.TempDir()
	e := &env{out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}, kea: newFake(), envMap: map[string]string{}}
	if example != "" {
		b, err := os.ReadFile("../../../reference/examples/" + example)
		if err != nil {
			t.Fatal(err)
		}
		e.cfg = filepath.Join(tmp, "gateway.yml")
		os.WriteFile(e.cfg, b, 0o644)
	}
	e.c = &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return e.envMap[k] },
		Runner: e.run, Now: func() time.Time { return now }, Ctx: context.Background()}
	old := kea.Dial
	kea.Dial = e.kea.dial
	t.Cleanup(func() { kea.Dial = old })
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

func TestKeaClient_RCLI10(t *testing.T) {
	f := newFake()
	k := &kea.Client{Path: "/x", Dial: f.dial}
	l, err := k.Leases()
	if err != nil || len(l) != 4 {
		t.Fatalf("leases %v %v", l, err)
	}
	want := `{"command":"lease4-get-all","service":["dhcp4"]}`
	got, _ := json.Marshal(f.requests[0])
	if string(got) != want {
		t.Errorf("request %s", got)
	}
	tests := []struct {
		name string
		resp any
		cmd  string
		err  string
		args string
		more bool
	}{
		{"result 3 is empty", map[string]any{"result": 3, "text": "0 IPv4 lease(s) found."}, "lease4-get-all", "", "", true},
		{"error", map[string]any{"result": 1, "text": "boom"}, "status-get", "Kea status-get: boom", "", false},
		{"error without text", map[string]any{"result": 1}, "status-get", "Kea status-get: error", "", false},
		{"agent list reply", []any{map[string]any{"result": 0, "arguments": map[string]any{"pid": 1}}}, "status-get", "", `{"pid":1}`, false},
		{"empty list", []any{}, "status-get", "Kea status-get: error", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeKea{responses: map[string]any{tc.cmd: tc.resp}}
			r, err := (&kea.Client{Path: "/x", Dial: f.dial}).Command(tc.cmd, nil)
			if tc.err != "" {
				if err == nil || err.Error() != tc.err {
					t.Fatalf("err %v, want %s", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.Empty != tc.more || string(r.Args) != tc.args {
				t.Errorf("reply %+v", r)
			}
		})
	}
	// connection errors
	_, err = (&kea.Client{Path: "/nope/sock"}).Command("status-get", nil)
	if err == nil || err.Error() != "Kea control socket /nope/sock not found (is kea-dhcp4 running?)" {
		t.Errorf("missing socket: %v", err)
	}
	// a server that closes without answering
	_, err = (&kea.Client{Path: "/x", Dial: func(string, time.Duration) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { s.Close() }()
		return c, nil
	}}).Command("status-get", nil)
	if err == nil || !strings.Contains(err.Error(), "Kea") {
		t.Errorf("closed: %v", err)
	}
	// a silent server hits the read timeout
	_, err = (&kea.Client{Path: "/x", Timeout: 20 * time.Millisecond, Dial: func(string, time.Duration) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { buf := make([]byte, 1024); s.Read(buf) }()
		return c, nil
	}}).Command("status-get", nil)
	if err == nil || err.Error() != "Kea control socket /x: timed out" {
		t.Errorf("timeout: %v", err)
	}
}

func TestKeaClient_RealSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "kea")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skip("no unix sockets:", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte(`{"result": 0, "arg`))
		time.Sleep(10 * time.Millisecond)
		c.Write([]byte(`uments": {"pid": 7}}`))
	}()
	r, err := (&kea.Client{Path: path}).Command("status-get", nil)
	if err != nil || string(r.Args) != `{"pid": 7}` {
		t.Fatalf("%v %v", r, err)
	}
}

func TestLeaseStatusAndFilter_RCLI10(t *testing.T) {
	n := float64(now.Unix())
	ls := []kea.Lease{
		{IP: "10.10.0.101", MAC: "aa:bb:cc:00:00:02", Hostname: "laptop", CLTT: now.Unix() - 60, ValidLft: 3600, State: 0},
		{IP: "10.10.0.100", MAC: "aa:bb:cc:00:00:01", Hostname: "printer", CLTT: now.Unix() - 60, ValidLft: 3600, State: 0},
		{IP: "10.10.0.102", MAC: "aa:bb:cc:00:00:03", Hostname: "old", CLTT: now.Unix() - 99999, ValidLft: 3600, State: 0},
		{IP: "10.10.0.103", MAC: "aa:bb:cc:00:00:04", Hostname: "bad", CLTT: now.Unix() - 60, ValidLft: 3600, State: 1},
		{IP: "10.10.0.9", MAC: "aa:bb:cc:00:00:05", Hostname: "", CLTT: now.Unix() - 60, ValidLft: 3600, State: 2},
	}
	st := []string{}
	for _, l := range ls {
		st = append(st, l.Status(n))
	}
	if strings.Join(st, ",") != "active,active,expired,declined,expired" {
		t.Errorf("states %v", st)
	}
	ips := func(f kea.Filter) string {
		var o []string
		for _, l := range kea.FilterLeases(ls, f, n) {
			o = append(o, l.IP)
		}
		return strings.Join(o, " ")
	}
	tests := []struct {
		f    kea.Filter
		want string
	}{
		{kea.Filter{Active: true}, "10.10.0.100 10.10.0.101"}, // numeric sort
		{kea.Filter{Expired: true}, "10.10.0.9 10.10.0.102"},
		{kea.Filter{MAC: "aa:bb:cc:00:00:02"}, "10.10.0.101"},
		{kea.Filter{Host: "PRINT"}, "10.10.0.100"},
		{kea.Filter{IP: "10.10.0.103"}, "10.10.0.103"},
	}
	for _, tc := range tests {
		if got := ips(tc.f); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.f, got, tc.want)
		}
	}
}

func TestStatus_RCLI23(t *testing.T) {
	e := setup(t, "gateway-standalone.yml")
	if rc := e.do("dhcp", "status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	want := "kea-dhcp4   pid 812, up 1h06m, last reload 1h05m ago\n" +
		"pool        2/154 addresses assigned (1%)  range 10.10.0.100 - 10.10.0.253\n" +
		"ack sent    40\nnak sent    30\n" +
		"warning     many NAKs: clients may be asking for addresses outside the pool\n"
	if e.out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", e.out, want)
	}
	// HA state of Kea
	e.kea.responses["status-get"] = map[string]any{"result": 0, "arguments": map[string]any{"pid": 1, "uptime": 5, "reload": 5,
		"high-availability": []any{map[string]any{"ha-servers": map[string]any{
			"local":  map[string]any{"role": "primary", "state": "hot-standby"},
			"remote": map[string]any{"server-name": "fw-b", "last-state": "hot-standby", "in-touch": true}}}}}}
	e.do("dhcp", "status")
	if !strings.Contains(e.out.String(), "HA          primary state=hot-standby; peer fw-b state=hot-standby in-touch=True\n") {
		t.Errorf("ha line: %s", e.out)
	}
}

func TestStatusDisabled_RCLI23(t *testing.T) {
	e := setup(t, "gateway-standalone.yml")
	b, _ := os.ReadFile(e.cfg)
	b = bytes.Replace(b, []byte("    enabled: true\n    range"), []byte("    enabled: false\n    range"), 1)
	os.WriteFile(e.cfg, b, 0o644)
	if rc := e.do("dhcp", "status"); rc != 0 || e.out.String() != "DHCP is disabled in dmzd.yml (lan.dhcp.enabled: false)\n" {
		t.Errorf("rc %d out %q err %q", rc, e.out, e.err)
	}
}

func TestStatusNoConfig_RCLI23(t *testing.T) {
	e := setup(t, "")
	e.envMap["DMZ_CONFIG"] = "/nonexistent/gateway.yml"
	e.do("dhcp", "status")
	if !strings.HasPrefix(e.out.String(), "kea-dhcp4   pid 812") || strings.Contains(e.out.String(), "range") {
		t.Errorf("%s", e.out)
	}
}

func TestLeases_RCLI23(t *testing.T) {
	e := setup(t, "")
	if rc := e.do("dhcp", "leases", "--active"); rc != 0 {
		t.Fatal(rc, e.err)
	}
	want := "IP           MAC                HOSTNAME  STATE   EXPIRES\n" +
		"10.10.0.100  aa:bb:cc:00:00:01  printer   active  in 59m00s\n" +
		"10.10.0.101  aa:bb:cc:00:00:02  laptop    active  in 59m00s\n\n2 lease(s)\n"
	if e.out.String() != want {
		t.Errorf("got:\n%s", e.out)
	}
	e.do("dhcp", "leases", "--expired")
	if !strings.Contains(e.out.String(), "expired  ago 1d02h") || !strings.Contains(e.out.String(), "1 lease(s)") {
		t.Errorf("%s", e.out)
	}
	e.do("dhcp", "leases", "--mac", "AA-BB-CC-00-00-02")
	if !strings.Contains(e.out.String(), "1 lease(s)") {
		t.Errorf("%s", e.out)
	}
	if rc := e.do("dhcp", "leases", "--ip", "nonsense"); rc != 1 || e.err.String() != "dmzctl: bad IPv4 address 'nonsense'\n" {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if rc := e.do("dhcp", "leases", "--mac", "zz"); rc != 1 || !strings.HasPrefix(e.err.String(), "dmzctl: ") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if rc := e.do("dhcp", "leases", "--active", "--expired"); rc != 2 {
		t.Errorf("exclusive: %d", rc)
	}
	e.kea.responses["lease4-get-all"] = map[string]any{"result": 3, "text": "0 IPv4 lease(s) found."}
	e.do("dhcp", "leases")
	if e.out.String() != "IP  MAC  HOSTNAME  STATE  EXPIRES\n\n0 lease(s)\n" {
		t.Errorf("empty: %q", e.out)
	}
}

func TestRelease_RCLI23(t *testing.T) {
	e := setup(t, "")
	if rc := e.do("dhcp", "release", "10.10.0.100"); rc != 0 || e.out.String() != "released 10.10.0.100\n" {
		t.Fatalf("%d %q", rc, e.err)
	}
	last := e.kea.requests[len(e.kea.requests)-1]
	if last["command"] != "lease4-del" || last["arguments"].(map[string]any)["ip-address"] != "10.10.0.100" {
		t.Errorf("%v", last)
	}
	e.kea.responses["lease4-del"] = map[string]any{"result": 3, "text": "not found"}
	if rc := e.do("dhcp", "release", "10.10.0.99"); rc != 1 || e.err.String() != "dmzctl: no lease for 10.10.0.99\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	if rc := e.do("dhcp", "release", "nonsense"); rc != 1 || e.err.String() != "dmzctl: bad IPv4 address 'nonsense'\n" {
		t.Errorf("%d %q", rc, e.err)
	}
}

// keaLog are the lines of DhcpTests (journalctl -o short-iso).
var keaLog = []string{
	"2026-10-09T16:01:02+0000 fw-a kea-dhcp4[812]: 2026-10-09 16:01:02.123 INFO  [kea-dhcp4.leases/812.140] DHCP4_LEASE_ALLOC [hwtype=1 aa:bb:cc:00:00:01], cid=[01:aa:bb:cc:00:00:01], tid=0x1a2b3c: lease 10.10.0.100 has been allocated for 3600 seconds",
	"2026-10-09T16:02:02+0000 fw-a kea-dhcp4[812]: 2026-10-09 16:02:02.000 INFO  [kea-dhcp4.leases/812.140] DHCP4_RELEASE [hwtype=1 aa:bb:cc:00:00:01], cid=[01:aa:bb:cc:00:00:01], tid=0x1: address 10.10.0.100 was released properly.",
	"2026-10-09T16:03:02+0000 fw-a kea-dhcp4[812]: 2026-10-09 16:03:02.000 INFO  [kea-dhcp4.leases/812.140] DHCP4_LEASE_ADVERT [hwtype=1 aa:bb:cc:00:00:02], cid=[01:aa], tid=0x2: lease 10.10.0.101 will be advertised",
	"2026-10-09T16:04:02+0000 fw-a kea-dhcp4[812]: 2026-10-09 16:04:02.000 WARN  [kea-dhcp4.leases/812.140] DHCP4_DECLINE_LEASE Received DHCPDECLINE for addr 10.10.0.102 from client [hwtype=1 aa:bb:cc:00:00:03], cid=[01:aa], tid=0x3",
	"2026-10-09T16:05:02+0000 fw-a kea-dhcp4[812]: 2026-10-09 16:05:02.000 INFO  [kea-dhcp4.dhcpsrv/812.140] DHCPSRV_MEMFILE_LFC_START starting LFC",
}

func TestParseHistory_RCLI11(t *testing.T) {
	var got []string
	for _, l := range keaLog {
		if e, ok := ParseHistory(l); ok {
			got = append(got, strings.Join([]string{e.Event, e.IP, e.MAC, e.TS}, "|"))
		} else {
			got = append(got, "-")
		}
	}
	want := []string{"ALLOC|10.10.0.100|aa:bb:cc:00:00:01|2026-10-09 16:01:02", "RELEASE|10.10.0.100|aa:bb:cc:00:00:01|2026-10-09 16:02:02",
		"OFFER|10.10.0.101|aa:bb:cc:00:00:02|2026-10-09 16:03:02", "DECLINE|10.10.0.102|aa:bb:cc:00:00:03|2026-10-09 16:04:02", "-"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %v", got)
	}
	if e, ok := ParseHistory("DHCP4_LEASE_REUSE foo lease 10.1.1.1 reused [hwtype=1 AA:BB]"); !ok || e.Event != "REUSE" || e.MAC != "aa:bb" || e.TS != "" {
		t.Errorf("reuse: %+v", e)
	}
}

func TestHistory_RCLI23(t *testing.T) {
	e := setup(t, "")
	e.run.On("journalctl", apply.Result{Stdout: strings.Join(keaLog, "\n") + "\n\n"})
	if rc := e.do("dhcp", "history"); rc != 0 {
		t.Fatal(rc, e.err)
	}
	if ran := e.run.Ran("journalctl"); len(ran) != 1 || ran[0] != "journalctl --no-pager -o cat -u kea-dhcp4 --since 86400 seconds ago -o short-iso" {
		t.Errorf("ran %v", ran)
	}
	want := "TIME                 EVENT    IP           MAC\n" +
		"2026-10-09 16:01:02  ALLOC    10.10.0.100  aa:bb:cc:00:00:01\n" +
		"2026-10-09 16:02:02  RELEASE  10.10.0.100  aa:bb:cc:00:00:01\n" +
		"2026-10-09 16:03:02  OFFER    10.10.0.101  aa:bb:cc:00:00:02\n" +
		"2026-10-09 16:04:02  DECLINE  10.10.0.102  aa:bb:cc:00:00:03\n" +
		"\n4 event(s) in the last 1d  (ALLOC = grant or renewal, OFFER = answer to a discover)\n"
	if e.out.String() != want {
		t.Errorf("got:\n%s", e.out)
	}
	e.do("dhcp", "history", "--mac", "aa:bb:cc:00:00:01", "--since", "2h", "-n", "1")
	if !strings.Contains(e.out.String(), "2 event(s) in the last 2h") || strings.Contains(e.out.String(), "16:01:02") || !strings.Contains(e.out.String(), "RELEASE") {
		t.Errorf("filtered: %s", e.out)
	}
	if rc := e.do("dhcp", "history", "--since", "soon"); rc != 1 || e.err.String() != "dmzctl: bad duration 'soon' (use e.g. 90s, 15m, 1h, 2d)\n" {
		t.Errorf("%d %q", rc, e.err)
	}
	e.run.Rules = nil
	e.run.Default = apply.Result{Err: os.ErrNotExist}
	if rc := e.do("dhcp", "history"); rc != 1 || !strings.Contains(e.err.String(), "journalctl: command not found") {
		t.Errorf("%d %q", rc, e.err)
	}
}

func TestReserve_RCLI6_RCLI23(t *testing.T) {
	e := setup(t, "gateway-standalone.yml")
	before, _ := os.ReadFile(e.cfg)
	if rc := e.do("dhcp", "reserve", "--host", "Camera", "--mac", "AA-BB-CC-00-00-09", "--ip", "10.10.0.30", "--no-apply"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if got := e.out.String(); got != "reserved 10.10.0.30 for camera (aa:bb:cc:00:00:09)\nnot applied (--no-apply); run `dmzctl apply` when ready\n" {
		t.Errorf("out %q", got)
	}
	after, _ := os.ReadFile(e.cfg)
	if !strings.Contains(string(after), "hostname: camera") || !strings.Contains(string(after), "mac: aa:bb:cc:00:00:09") {
		t.Errorf("config:\n%s", after)
	}
	bak, err := os.ReadFile(e.cfg + ".bak")
	if err != nil || !bytes.Equal(bak, before) {
		t.Errorf("backup: %v", err)
	}
	// the same again: duplicates
	tests := []struct {
		host, mac, ip, want string
	}{
		{"x", "aa:bb:cc:00:00:01", "10.10.0.31", "dmzctl: MAC aa:bb:cc:00:00:01 already reserved (printer 10.10.0.20)\n"},
		{"x", "aa:bb:cc:00:00:0a", "10.10.0.20", "dmzctl: IP 10.10.0.20 already reserved for printer\n"},
		{"printer", "aa:bb:cc:00:00:0a", "10.10.0.31", "dmzctl: hostname 'printer' already reserved (10.10.0.20)\n"},
		{"x", "aa:bb:cc:00:00:0a", "nonsense", "dmzctl: bad IPv4 address 'nonsense'\n"},
	}
	for _, tc := range tests {
		if rc := e.do("dhcp", "reserve", "--host", tc.host, "--mac", tc.mac, "--ip", tc.ip); rc != 1 || e.err.String() != tc.want {
			t.Errorf("%+v: rc %d %q", tc, rc, e.err)
		}
	}
	if rc := e.do("dhcp", "reserve", "--host", "x", "--mac", "zz", "--ip", "10.10.0.31"); rc != 1 || !strings.HasPrefix(e.err.String(), "dmzctl: --mac: ") {
		t.Errorf("bad mac: %q", e.err)
	}
	// the gateway's own address is rejected by the validator and leaves the file alone (an address in the pool is accepted, Q-DHCP-6)
	cur, _ := os.ReadFile(e.cfg)
	if rc := e.do("dhcp", "reserve", "--host", "gw", "--mac", "aa:bb:cc:00:00:0b", "--ip", "10.10.0.1"); rc != 1 ||
		!strings.HasPrefix(e.err.String(), "change rejected, config would be invalid:\n  - ") {
		t.Errorf("gateway: rc %d %q", rc, e.err)
	}
	if now, _ := os.ReadFile(e.cfg); !bytes.Equal(now, cur) {
		t.Error("file changed")
	}
	// dry run: a diff, nothing written
	if rc := e.do("dhcp", "reserve", "--host", "cam", "--mac", "aa:bb:cc:00:00:0c", "--ip", "10.10.0.32", "--dry-run"); rc != 0 ||
		!strings.HasPrefix(e.out.String(), "--- current\n+++ proposed\n") || !strings.Contains(e.out.String(), "+      - hostname: cam") && !strings.Contains(e.out.String(), "10.10.0.32") {
		t.Errorf("dry run: rc %d\n%s", rc, e.out)
	}
	if now, _ := os.ReadFile(e.cfg); !bytes.Equal(now, cur) {
		t.Error("dry run wrote")
	}
}

// TestReserve_RCLI106_ListForm: on a lan: list, reserve without --zone names the zones and the flag and writes nothing; with --zone the reservation
// goes into that zone (the field box's list was refused with "the mapping form of lan: only", NEXT-RELEASE 2026-11-25).
func TestReserve_RCLI106_ListForm(t *testing.T) {
	e := setup(t, "gateway-multi-lan.yml")
	before, _ := os.ReadFile(e.cfg)
	if rc := e.do("dhcp", "reserve", "--host", "cam", "--mac", "aa:bb:cc:00:00:09", "--ip", "10.30.0.30", "--no-apply"); rc != 1 ||
		!strings.Contains(e.err.String(), "lan: 2 zones (office, guest): name one with --zone") {
		t.Fatalf("no --zone: rc %d %q", rc, e.err)
	}
	if now, _ := os.ReadFile(e.cfg); !bytes.Equal(now, before) {
		t.Fatal("the file changed on a refusal")
	}
	if rc := e.do("dhcp", "reserve", "--zone", "guest", "--host", "cam", "--mac", "aa:bb:cc:00:00:09", "--ip", "10.30.0.30", "--no-apply"); rc != 0 {
		t.Fatalf("--zone guest: rc %d %s", rc, e.err)
	}
	after, _ := os.ReadFile(e.cfg)
	g := string(after)[strings.Index(string(after), "name: guest"):]
	if !strings.Contains(g, "hostname: cam") || strings.Contains(string(after)[:strings.Index(string(after), "name: guest")], "hostname: cam") {
		t.Errorf("the reservation is not in the guest zone:\n%s", after)
	}
}
