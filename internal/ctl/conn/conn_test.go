// SPDX-License-Identifier: GPL-2.0-only

package conn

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

const ctList = `tcp      6 431999 ESTABLISHED src=10.10.0.5 dst=93.184.216.34 sport=51234 dport=443 packets=10 bytes=1200 src=93.184.216.34 dst=203.0.113.2 sport=443 dport=51234 packets=8 bytes=9000 [ASSURED] mark=0 use=1
tcp      6 118 SYN_SENT src=10.10.0.9 dst=198.51.100.9 sport=40001 dport=22 packets=3 bytes=180 [UNREPLIED] src=198.51.100.9 dst=203.0.113.2 sport=22 dport=40001 packets=0 bytes=0 mark=0 use=1
udp      17 25 src=10.10.0.5 dst=9.9.9.9 sport=40000 dport=53 packets=1 bytes=70 [UNREPLIED] src=9.9.9.9 dst=10.10.0.5 sport=53 dport=40000 packets=0 bytes=0 mark=0 use=1
icmp     1 28 src=10.10.0.7 dst=8.8.8.8 type=8 code=0 id=4242 packets=1 bytes=84 [UNREPLIED] src=8.8.8.8 dst=10.10.0.7 type=0 code=0 id=4242 packets=0 bytes=0 mark=0 use=1
`

const ctEvent = "[1700000000.123456]\t    [NEW] tcp      6 120 SYN_SENT src=10.10.0.5 dst=1.1.1.1 sport=5555 dport=443 [UNREPLIED] src=1.1.1.1 dst=203.0.113.2 sport=443 dport=5555"
const ctExtended = "ipv4     2 tcp      6 300 ESTABLISHED src=10.10.0.5 dst=1.1.1.1 sport=1 dport=2 src=1.1.1.1 dst=10.10.0.5 sport=2 dport=1 [ASSURED] mark=0 delta-time=75 use=1"
const ctStats = `cpu=0       found=0 invalid=3 insert=0 insert_failed=0 drop=0 early_drop=0 error=0 search_restart=1
cpu=1       found=1 invalid=4 insert=0 insert_failed=2 drop=1 early_drop=0 error=0 search_restart=0
`
const drop1 = "2026-10-09T16:01:02+0000 fw-a kernel: dmz-drop: IN=wan0 OUT= MAC=aa:bb:cc:dd:ee:01:11:22:33:44:55:66:08:00 SRC=198.51.100.7 DST=203.0.113.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1234 DF PROTO=TCP SPT=44444 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"
const drop2 = "2026-10-09T16:02:09+0000 fw-a kernel: dmz-drop: IN=lan0 OUT=wan0 MAC=aa SRC=10.10.0.9 DST=1.2.3.4 LEN=40 PROTO=UDP SPT=5000 DPT=53"

func newCtx(root string) (*cli.Ctx, *bytes.Buffer, *bytes.Buffer, *apply.FakeRunner) {
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	run := &apply.FakeRunner{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""),
		Env:    func(k string) string { return map[string]string{"DMZ_ROOT": root}[k] },
		Runner: run, Now: func() time.Time { return time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC) }, Ctx: context.Background()}
	return c, out, errb, run
}

func runCmd(c *cli.Ctx, argv ...string) int {
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"conn"}, argv...))
}

func TestParseConntrack_RCLI7(t *testing.T) {
	lines := strings.Split(ctList, "\n")
	tests := []struct {
		name, line string
		check      func(t *testing.T, e *Entry)
	}{
		{"tcp established with accounting", lines[0], func(t *testing.T, e *Entry) {
			if e.Proto != "tcp" || e.State != "ESTABLISHED" || *e.TTL != 431999 || e.Src != "10.10.0.5" || *e.Sport != 51234 || e.Dst != "93.184.216.34" || *e.Dport != 443 {
				t.Errorf("%+v", e)
			}
			if e.RSrc != "93.184.216.34" || e.RDst != "203.0.113.2" || *e.RSport != 443 || *e.RDport != 51234 {
				t.Errorf("reply %+v", e)
			}
			if *e.OPackets != 10 || *e.OBytes != 1200 || *e.RPackets != 8 || *e.RBytes != 9000 || !hasFlag(e, "ASSURED") {
				t.Errorf("counters %+v", e)
			}
		}},
		{"udp unreplied has no state", lines[2], func(t *testing.T, e *Entry) {
			if e.Proto != "udp" || e.State != "" || !hasFlag(e, "UNREPLIED") || *e.Dport != 53 {
				t.Errorf("%+v", e)
			}
		}},
		{"icmp", lines[3], func(t *testing.T, e *Entry) {
			if e.Proto != "icmp" || e.Src != "10.10.0.7" || e.Dst != "8.8.8.8" || *e.IcmpType != 8 || e.Sport != nil {
				t.Errorf("%+v", e)
			}
		}},
		{"event with timestamp prefix", ctEvent, func(t *testing.T, e *Entry) {
			if e.Event != "NEW" || e.State != "SYN_SENT" || *e.Dport != 443 {
				t.Errorf("%+v", e)
			}
		}},
		{"extended prefix and delta-time", ctExtended, func(t *testing.T, e *Entry) {
			if e.Proto != "tcp" || *e.Age != 75 || e.State != "ESTABLISHED" {
				t.Errorf("%+v", e)
			}
		}},
		{"keys before any src are ignored", "tcp 6 sport=9 src=1.1.1.1 dst=2.2.2.2", func(t *testing.T, e *Entry) {
			if e.Sport != nil || e.Src != "1.1.1.1" {
				t.Errorf("%+v", e)
			}
		}},
		{"summary line", "conntrack v1.4.9: 4 flow entries have been shown.", func(t *testing.T, e *Entry) {
			if e != nil {
				t.Errorf("want nil, got %+v", e)
			}
		}},
		{"empty", "", func(t *testing.T, e *Entry) {
			if e != nil {
				t.Error("want nil")
			}
		}},
		{"no original src", "tcp 6 100 ESTABLISHED dst=1.1.1.1", func(t *testing.T, e *Entry) {
			if e != nil {
				t.Error("want nil")
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.check(t, ParseConntrack(tt.line)) })
	}
}

func TestParseDrop_RCLI8(t *testing.T) {
	d := ParseDrop(drop1)
	if d == nil || d.Get("IN") != "wan0" || d.Get("OUT") != "" || d.Get("SRC") != "198.51.100.7" || d.Get("PROTO") != "TCP" || d.TS != "2026-10-09 16:01:02" {
		t.Fatalf("%+v", d)
	}
	if p, ok := d.Int("SPT"); !ok || p != 44444 {
		t.Error("SPT")
	}
	if strings.Join(d.Flags, ",") != "DF,SYN" {
		t.Errorf("flags %v", d.Flags)
	}
	if ParseDrop("kernel: something else SRC=1.2.3.4") != nil || ParseDrop("dmz-drop: IN=a") != nil {
		t.Error("not a drop")
	}
}

func TestParseStats_RCLI14(t *testing.T) {
	st := ParseStats(ctStats)
	if st["invalid"] != 7 || st["insert_failed"] != 2 || st["drop"] != 1 || st["found"] != 1 {
		t.Errorf("%v", st)
	}
}

func TestPyslices(t *testing.T) {
	x := []int{1, 2, 3, 4}
	if len(headN(x, 2)) != 2 || len(headN(x, 0)) != 4 || len(headN(x, -1)) != 3 || len(headN(x, 9)) != 4 || len(tailN(x, 2)) != 2 || tailN(x, 2)[0] != 3 || len(tailN(x, 0)) != 4 {
		t.Error("slices")
	}
}

func TestList_RCLI21(t *testing.T) {
	setup := func() (*cli.Ctx, *bytes.Buffer, *bytes.Buffer, *apply.FakeRunner) {
		c, o, e, r := newCtx(t.TempDir())
		r.On(`^conntrack -L`, apply.Result{Stdout: ctList, Stderr: "conntrack v1.4.9: 4 flow entries have been shown."})
		return c, o, e, r
	}
	tests := []struct {
		name string
		argv []string
		want []string
		not  []string
	}{
		{"all", []string{"list"}, []string{"10.10.0.5:51234 -> 93.184.216.34:443", "UNREPLIED", "BYTES(o/r)", "4 connection(s)", "1.2K/8.8K", "SYN_SENT UNREPLIED"}, []string{"AGE"}},
		{"port", []string{"list", "--port", "22"}, []string{"198.51.100.9:22"}, []string{"93.184.216.34"}},
		{"proto", []string{"list", "--proto", "udp"}, []string{"1 connection(s)"}, nil},
		{"state is case-insensitive", []string{"list", "--state", "established"}, []string{"1 connection(s)"}, nil},
		{"src", []string{"list", "--src", "10.10.0.5"}, []string{"2 connection(s)"}, nil},
		{"limit", []string{"list", "--limit", "1"}, []string{"4 connection(s) (showing 1)"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, out, _, run := setup()
			if code := runCmd(c, tt.argv...); code != 0 {
				t.Fatalf("exit %d", code)
			}
			for _, w := range tt.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("missing %q in\n%s", w, out)
				}
			}
			for _, w := range tt.not {
				if strings.Contains(out.String(), w) {
					t.Errorf("unexpected %q in\n%s", w, out)
				}
			}
			if len(run.Ran("conntrack -L")) != 1 {
				t.Error("conntrack -L not run once")
			}
		})
	}
}

func TestList_Format(t *testing.T) {
	c, out, _, run := newCtx(t.TempDir())
	run.On(`conntrack -L`, apply.Result{Stdout: ctList})
	runCmd(c, "list")
	lines := strings.Split(out.String(), "\n")
	if !strings.HasPrefix(lines[0], "PROTO  STATE ") || !strings.HasPrefix(lines[1], "tcp    ESTABLISHED") {
		t.Errorf("%q", lines[:2])
	}
	if !strings.HasPrefix(lines[3], "udp    UNREPLIED") || !strings.HasPrefix(lines[4], "icmp   UNREPLIED") {
		t.Errorf("%q", lines[3:5])
	}
	if lines[len(lines)-3] != "" || lines[len(lines)-2] != "4 connection(s)" {
		t.Errorf("tail %q", lines[len(lines)-3:])
	}
}

func TestList_AgeColumn(t *testing.T) {
	c, out, _, run := newCtx(t.TempDir())
	run.On(`conntrack -L`, apply.Result{Stdout: ctExtended + "\n"})
	runCmd(c, "list")
	if !strings.Contains(out.String(), "PROTO  STATE        AGE    TTL  ORIGINAL") || !strings.Contains(out.String(), "1m15s") {
		t.Error(out.String())
	}
}

func TestList_Errors(t *testing.T) {
	tests := []struct {
		name  string
		argv  []string
		setup func(r *apply.FakeRunner)
		want  string
	}{
		{"bad ip", []string{"list", "--src", "nope"}, func(r *apply.FakeRunner) {}, "dmzctl: bad IP address 'nope'\n"},
		{"failure", []string{"list"}, func(r *apply.FakeRunner) {
			r.On(`conntrack`, apply.Result{Code: 1, Stderr: "Operation not permitted\n"})
		}, "dmzctl: conntrack -L failed: Operation not permitted\n"},
		{"failure no text", []string{"list"}, func(r *apply.FakeRunner) { r.On(`conntrack`, apply.Result{Code: 1}) }, "dmzctl: conntrack -L failed: need root?\n"},
		{"missing", []string{"list"}, func(r *apply.FakeRunner) { r.On(`conntrack`, apply.Result{Err: os.ErrNotExist}) }, "dmzctl: conntrack: command not found (is the package installed?)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, out, errb, run := newCtx(t.TempDir())
			tt.setup(run)
			if code := runCmd(c, tt.argv...); code != 1 || errb.String() != tt.want || out.Len() != 0 {
				t.Errorf("code %d stderr %q stdout %q", code, errb, out)
			}
		})
	}
}

func TestTop_RCLI21(t *testing.T) {
	c, out, _, run := newCtx(t.TempDir())
	run.On(`conntrack -L`, apply.Result{Stdout: ctList})
	runCmd(c, "top")
	want := "SRC        CONNECTIONS  BYTES\n10.10.0.5  2            10.0K\n10.10.0.7  1            84B\n10.10.0.9  1            180B\n"
	if out.String() != want {
		t.Errorf("got\n%s", out)
	}
	out.Reset()
	runCmd(c, "top", "--by", "port", "-n", "2")
	if !strings.Contains(out.String(), "PORT") || !strings.Contains(out.String(), "tcp/22") || strings.Contains(out.String(), "udp/53") && strings.Count(out.String(), "\n") != 3 {
		t.Errorf("got\n%s", out)
	}
	out.Reset()
	runCmd(c, "top", "--by", "port")
	if !strings.Contains(out.String(), "tcp/443") || !strings.Contains(out.String(), "udp/53") || !strings.Contains(out.String(), "icmp") {
		t.Errorf("got\n%s", out)
	}
}

func TestStats_RCLI21(t *testing.T) {
	root := t.TempDir()
	nf := filepath.Join(root, "proc/sys/net/netfilter")
	os.MkdirAll(nf, 0o755)
	os.WriteFile(filepath.Join(nf, "nf_conntrack_count"), []byte("1000\n"), 0o644)
	os.WriteFile(filepath.Join(nf, "nf_conntrack_max"), []byte("4000\n"), 0o644)
	c, out, _, run := newCtx(root)
	run.On(`conntrack -S`, apply.Result{Stdout: ctStats})
	if code := runCmd(c, "stats"); code != 0 {
		t.Fatal(code)
	}
	want := "table      1000 / 4000 (25.0% full)\nfound          1\ninvalid        7\ninsert         0\ninsert_failed  2   <-- table full or clashing\ndrop           1   <-- table full or clashing\nearly_drop     0\nerror          0\nsearch_restart 1\n"
	if out.String() != want {
		t.Errorf("got\n%s", out)
	}
	// no /proc: conntrack -C, then unknown
	for _, tt := range []struct{ c, want string }{{"1234\n", "table      1234 entries\n"}, {"", "table      unknown (conntrack module not loaded?)\n"}} {
		c, out, _, run := newCtx(t.TempDir())
		run.On(`conntrack -C`, apply.Result{Stdout: tt.c, Code: map[bool]int{true: 0, false: 1}[tt.c != ""]})
		run.On(`conntrack -S`, apply.Result{Stdout: ctStats})
		runCmd(c, "stats")
		if !strings.HasPrefix(out.String(), tt.want) {
			t.Errorf("got %q", out)
		}
	}
	c, out, errb, run := newCtx(t.TempDir())
	run.On(`conntrack -S`, apply.Result{Code: 1})
	if code := runCmd(c, "stats"); code != 1 || errb.String() != "dmzctl: conntrack -S failed: need root?\n" || !strings.HasPrefix(out.String(), "table ") {
		t.Errorf("%d %q %q", code, errb, out)
	}
}

func TestKill_RCLI21(t *testing.T) {
	c, out, _, run := newCtx(t.TempDir())
	run.On(`conntrack -D`, apply.Result{Stderr: "conntrack v1.4.9 (conntrack-tools): 2 flow entries have been deleted.\n"})
	if code := runCmd(c, "kill", "--src", "10.10.0.9", "--proto", "tcp", "--port", "22"); code != 0 {
		t.Fatal(code)
	}
	if run.Log[0] != "conntrack -D -s 10.10.0.9 -p tcp --dport 22" || !strings.Contains(out.String(), "2 flow entries have been deleted") {
		t.Errorf("%v %q", run.Log, out)
	}
	tests := []struct {
		name string
		argv []string
		res  apply.Result
		want string
		code int
		out  string
	}{
		{"no filter", []string{"kill"}, apply.Result{}, "dmzctl: refusing to delete everything: give at least one of --src --dst --proto --port\n", 1, ""},
		{"port needs proto", []string{"kill", "--port", "22"}, apply.Result{}, "dmzctl: --port needs --proto (conntrack requires a protocol)\n", 1, ""},
		{"bad ip", []string{"kill", "--dst", "x"}, apply.Result{}, "dmzctl: bad IP address 'x'\n", 1, ""},
		{"nothing matched is fine", []string{"kill", "--dst", "1.2.3.4"}, apply.Result{Code: 1, Stderr: "0 flow entries have been deleted.\n"}, "", 0, "0 flow entries have been deleted.\n"},
		{"failure", []string{"kill", "--dst", "1.2.3.4"}, apply.Result{Code: 1, Stderr: "Operation not permitted\n"}, "dmzctl: conntrack -D failed: Operation not permitted\n", 1, ""},
		{"empty output", []string{"kill", "--dst", "1.2.3.4"}, apply.Result{}, "", 0, "done\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, out, errb, run := newCtx(t.TempDir())
			run.On(`conntrack -D`, tt.res)
			if code := runCmd(c, tt.argv...); code != tt.code || errb.String() != tt.want || out.String() != tt.out {
				t.Errorf("%d %q %q", code, errb, out)
			}
		})
	}
}

func TestDrops_RCLI21(t *testing.T) {
	setup := func() (*cli.Ctx, *bytes.Buffer, *apply.FakeRunner) {
		c, out, _, run := newCtx(t.TempDir())
		run.On(`^journalctl`, apply.Result{Stdout: drop1 + "\n\n" + drop2 + "\n2026-10-09T16:03:00+0000 fw-a kernel: usb 1-1: reset\n"})
		return c, out, run
	}
	c, out, run := setup()
	if code := runCmd(c, "drops"); code != 0 {
		t.Fatal(code)
	}
	if run.Log[0] != "journalctl --no-pager -o cat -k --since 3600 seconds ago -o short-iso" {
		t.Errorf("%q", run.Log[0])
	}
	want := `TIME                 IN    OUT   PROTO  SRC           SPORT  DST          DPORT  FLAGS
2026-10-09 16:01:02  wan0  -     TCP    198.51.100.7  44444  203.0.113.2  22     DF SYN
2026-10-09 16:02:09  lan0  wan0  UDP    10.10.0.9     5000   1.2.3.4      53

2 drop(s) in the last 1h  [rate-limited log copy; counts are a lower bound]
top sources: 198.51.100.7 (1), 10.10.0.9 (1)
`
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
	for _, tt := range []struct {
		argv []string
		want string
	}{
		{[]string{"drops", "--port", "53"}, "1 drop(s)"},
		{[]string{"drops", "--src", "198.51.100.7"}, "1 drop(s)"},
		{[]string{"drops", "-n", "1"}, "2 drop(s) in the last 1h (showing last 1)"},
		{[]string{"drops", "--since", "2d"}, "in the last 2d"},
	} {
		c, out, _ := setup()
		runCmd(c, tt.argv...)
		if !strings.Contains(out.String(), tt.want) {
			t.Errorf("%v: %s", tt.argv, out)
		}
	}
	c, _, errb, _ := newCtx(t.TempDir())
	if code := runCmd(c, "drops", "--since", "soon"); code != 1 || errb.String() != "dmzctl: bad duration 'soon' (use e.g. 90s, 15m, 1h, 2d)\n" {
		t.Errorf("%d %q", code, errb)
	}
}

func TestWatch_RCLI21(t *testing.T) {
	lines := []string{ctEvent + "\n", "garbage\n",
		"    [DESTROY] udp      17 src=10.10.0.5 dst=9.9.9.9 sport=40000 dport=53 src=9.9.9.9 dst=10.10.0.5 sport=53 dport=40000\n"}
	defer func(old func(*cli.Ctx, []string, func(string)) error) { Stream = old }(Stream)
	var argv []string
	Stream = func(c *cli.Ctx, a []string, fn func(string)) error {
		argv = a
		for _, l := range lines {
			fn(l)
		}
		return nil
	}
	c, out, _, _ := newCtx(t.TempDir())
	if code := runCmd(c, "watch"); code != 0 {
		t.Fatal(code)
	}
	want := "NEW      tcp   10.10.0.5:5555 -> 1.1.1.1:443  SYN_SENT UNREPLIED\nDESTROY  udp   10.10.0.5:40000 -> 9.9.9.9:53\n"
	if out.String() != want || strings.Join(argv, " ") != "conntrack -E -o timestamp" {
		t.Errorf("got %q %v", out, argv)
	}
	c, out, _, _ = newCtx(t.TempDir())
	runCmd(c, "watch", "--proto", "udp")
	if strings.Contains(out.String(), "NEW") || !strings.Contains(out.String(), "DESTROY") {
		t.Error(out.String())
	}
	Stream = func(c *cli.Ctx, a []string, fn func(string)) error { fn(lines[0]); return errInterrupted }
	c, out, _, _ = newCtx(t.TempDir())
	if code := runCmd(c, "watch"); code != 0 || !strings.HasSuffix(out.String(), "UNREPLIED\n\n") {
		t.Errorf("%d %q", code, out)
	}
	c, _, errb, _ := newCtx(t.TempDir())
	if code := runCmd(c, "watch", "--src", "x"); code != 1 || errb.String() != "dmzctl: bad IP address 'x'\n" {
		t.Errorf("%d %q", code, errb)
	}
}

func TestGroupWithoutSubcommand_RCLI3(t *testing.T) {
	c, out, _, _ := newCtx(t.TempDir())
	if code := runCmd(c); code != 2 || !strings.Contains(out.String(), "usage") {
		t.Errorf("%d %q", code, out)
	}
}
