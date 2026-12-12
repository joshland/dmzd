// SPDX-License-Identifier: GPL-2.0-only

package journal

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

var t0 = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

func noEnv(string) string { return "" }

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func clock() func() time.Time {
	t := t0
	return func() time.Time { t = t.Add(10 * time.Millisecond); return t }
}

func readLines(t *testing.T, root string) []Entry {
	t.Helper()
	var out []Entry
	files, _ := filepath.Glob(filepath.Join(root, Dir, "*.jsonl"))
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		s := bufio.NewScanner(fh)
		s.Buffer(make([]byte, 1<<20), 1<<20)
		for s.Scan() {
			var e Entry
			if err := json.Unmarshal(s.Bytes(), &e); err != nil {
				t.Fatalf("%s: not JSON: %q", f, s.Text())
			}
			out = append(out, e)
		}
		fh.Close()
	}
	return out
}

func TestEnabled_RLOG12_SwitchAndEnvironment(t *testing.T) {
	cases := []struct {
		name   string
		marker bool
		env    map[string]string
		want   bool
	}{
		{"off by default", false, nil, false},
		{"marker on", true, nil, true},
		{"env forces on", false, map[string]string{"DMZ_JOURNAL": "1"}, true},
		{"env forces off over the marker", true, map[string]string{"DMZ_JOURNAL": "0"}, false},
		{"env on spelled out", false, map[string]string{"DMZ_JOURNAL": "on"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.marker {
				if err := SwitchOn(root, t0, "test"); err != nil {
					t.Fatal(err)
				}
			}
			if got := Enabled(root, envOf(tc.env)); got != tc.want {
				t.Errorf("Enabled = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSwitch_RLOG12_OnOffStatus(t *testing.T) {
	root := t.TempDir()
	if st := Status(root); st.On {
		t.Fatalf("fresh box: %+v", st)
	}
	if err := SwitchOn(root, t0, "dmzctl journal on"); err != nil {
		t.Fatal(err)
	}
	st := Status(root)
	if !st.On || !st.Since.Equal(t0) || st.By != "dmzctl journal on" {
		t.Errorf("after on: %+v", st)
	}
	fi, err := os.Stat(filepath.Join(root, Marker))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("marker mode %v %v", fi, err)
	}
	if err := SwitchOff(root); err != nil {
		t.Fatal(err)
	}
	if Status(root).On {
		t.Error("still on after off")
	}
	if err := SwitchOff(root); err != nil {
		t.Errorf("off twice: %v", err)
	}
}

func TestOpen_RLOG12_OffWritesNothing(t *testing.T) {
	root := t.TempDir()
	j := Open(root, noEnv, "dmzctl", []string{"apply"}, clock())
	inner := &apply.FakeRunner{}
	r := j.Wrap(inner)
	r.Run(context.Background(), apply.Cmd{Argv: []string{"true"}})
	j.End(0)
	if len(inner.Log) != 1 {
		t.Errorf("the command did not run through the wrapper: %v", inner.Log)
	}
	if _, err := os.Stat(filepath.Join(root, Dir)); !os.IsNotExist(err) {
		t.Errorf("journal dir exists while off: %v", err)
	}
}

func TestOpen_RLOG12_RecordsStartCommandsEnd(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	j := Open(root, noEnv, "dmzctl", []string{"host", "takeover", "--rename-links"}, clock())
	inner := &apply.FakeRunner{}
	inner.On(`^systemctl disable`, apply.Result{Code: 1, Stderr: "Unit NetworkManager.service does not exist\n"})
	r := j.Wrap(inner)
	r.Run(context.Background(), apply.Cmd{Argv: []string{"systemctl", "is-active", "systemd-networkd"}})
	r.Run(context.Background(), apply.Cmd{Argv: []string{"systemctl", "disable", "--now", "NetworkManager"}})
	r.Run(context.Background(), apply.Cmd{Shell: "nft -c -f /etc/dmz/nftables.hold"})
	j.Event("step", "apply the configuration")
	j.End(1)

	es := readLines(t, root)
	if len(es) != 6 {
		t.Fatalf("want start, 3 exec, step, end; got %d: %+v", len(es), es)
	}
	if es[0].Kind != "start" || es[0].Prog != "dmzctl" || strings.Join(es[0].Argv, " ") != "host takeover --rename-links" || es[0].Version == "" || es[0].PID == 0 {
		t.Errorf("start: %+v", es[0])
	}
	for _, e := range es {
		if e.Op != es[0].Op || e.Op == "" {
			t.Errorf("op ids differ: %q vs %q", e.Op, es[0].Op)
		}
	}
	ok, failed := es[1], es[2]
	if ok.Kind != "exec" || ok.Code != 0 || ok.Stderr != "" || strings.Join(ok.Argv, " ") != "systemctl is-active systemd-networkd" {
		t.Errorf("exec ok: %+v", ok)
	}
	if failed.Code != 1 || !strings.Contains(failed.Stderr, "does not exist") {
		t.Errorf("a failed command keeps its stderr: %+v", failed)
	}
	if es[3].Shell != "nft -c -f /etc/dmz/nftables.hold" {
		t.Errorf("shell: %+v", es[3])
	}
	if es[4].Kind != "step" || es[4].Msg != "apply the configuration" {
		t.Errorf("step: %+v", es[4])
	}
	if es[5].Kind != "end" || es[5].Code != 1 || es[5].MS <= 0 {
		t.Errorf("end: %+v", es[5])
	}
	fi, _ := os.Stat(filepath.Join(root, Dir))
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	files, _ := filepath.Glob(filepath.Join(root, Dir, "*.jsonl"))
	for _, f := range files {
		fi, _ := os.Stat(f)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", f, fi.Mode().Perm())
		}
		if filepath.Base(f) != "2026-11-22.jsonl" {
			t.Errorf("file name %s", f)
		}
	}
}

func TestRedact_RLOG12_NoSecretIsRecorded(t *testing.T) {
	const secret = "s3cr3t-VALUE"
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	j := Open(root, noEnv, "dmzctl", []string{"secret", "set", "--token", secret, "--password=" + secret, "ha/sync.key"}, clock())
	inner := &apply.FakeRunner{}
	inner.On(`^wg genkey`, apply.Result{Stdout: secret + "\n"})
	inner.On(`^wg showconf`, apply.Result{Code: 1, Stdout: "PrivateKey = " + secret, Stderr: "PrivateKey = " + secret})
	inner.On(`^chpasswd`, apply.Result{Code: 1, Stderr: "bad " + secret})
	inner.On(`^curl`, apply.Result{Code: 7, Stderr: "failed"})
	r := j.Wrap(inner)
	ctx := context.Background()
	r.Run(ctx, apply.Cmd{Argv: []string{"wg", "genkey"}})
	r.Run(ctx, apply.Cmd{Argv: []string{"wg", "showconf", "wg0"}})
	r.Run(ctx, apply.Cmd{Argv: []string{"chpasswd"}, Stdin: "installer:" + secret})
	r.Run(ctx, apply.Cmd{Argv: []string{"curl", "-u", "user:" + secret, "--header", "Authorization: token " + secret, "https://x"}})
	r.Run(ctx, apply.Cmd{Shell: "echo x | dmzctl secret set --psk " + secret + " /p"})
	r.Run(ctx, apply.Cmd{Argv: []string{"ip", "link", "set", "wan0", "up"}})
	j.End(0)

	raw := ""
	files, _ := filepath.Glob(filepath.Join(root, Dir, "*.jsonl"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		raw += string(b)
	}
	if strings.Contains(raw, secret) {
		t.Fatalf("a secret reached the journal:\n%s", raw)
	}
	es := readLines(t, root)
	var sawStdin, sawPlain bool
	for _, e := range es {
		if e.StdinBytes > 0 {
			sawStdin = true
		}
		if strings.Join(e.Argv, " ") == "ip link set wan0 up" {
			sawPlain = true
		}
	}
	if !sawStdin || !sawPlain {
		t.Errorf("stdin length or the plain command missing: %s", raw)
	}
}

func TestOpen_RLOG12_UnwritableNeverFails(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	// the log directory's parent is a file: nothing can be created there
	if err := os.MkdirAll(filepath.Join(root, "var/log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "var/log/dmz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	j := Open(root, noEnv, "dmzctl", []string{"status"}, clock())
	inner := &apply.FakeRunner{}
	res := j.Wrap(inner).Run(context.Background(), apply.Cmd{Argv: []string{"true"}})
	j.Event("step", "x")
	j.End(0)
	if !res.OK() || len(inner.Log) != 1 {
		t.Errorf("the command must run regardless: %+v %v", res, inner.Log)
	}
}

func TestPrune_RLOG12_KeepsThirtyDays(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	dir := filepath.Join(root, Dir)
	_ = os.MkdirAll(dir, 0o700)
	for _, d := range []string{"2026-10-01", "2026-10-23", "2026-10-24", "2026-11-21"} {
		_ = os.WriteFile(filepath.Join(dir, d+".jsonl"), []byte("{}\n"), 0o600)
	}
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("keep"), 0o600)
	j := Open(root, noEnv, "dmzctl", nil, clock())
	j.End(0)
	for name, want := range map[string]bool{"2026-10-01.jsonl": false, "2026-10-23.jsonl": false, "2026-10-24.jsonl": true, "2026-11-21.jsonl": true, "2026-11-22.jsonl": true, "notes.txt": true} {
		_, err := os.Stat(filepath.Join(dir, name))
		if (err == nil) != want {
			t.Errorf("%s exists=%v, want %v", name, err == nil, want)
		}
	}
}

func TestLiveRunner_RLOG12_FollowsTheSwitch(t *testing.T) {
	root := t.TempDir()
	inner := &apply.FakeRunner{}
	lr := &LiveRunner{Inner: inner, Root: root, Env: noEnv, Prog: "dmzd serve", Now: clock()}
	ctx := context.Background()
	lr.Run(ctx, apply.Cmd{Argv: []string{"nft", "list", "tables"}})
	if len(readLines(t, root)) != 0 {
		t.Fatal("recorded while off")
	}
	_ = SwitchOn(root, t0, "test")
	lr.Run(ctx, apply.Cmd{Argv: []string{"systemctl", "reload", "dnsdist"}})
	_ = SwitchOff(root)
	lr.Run(ctx, apply.Cmd{Argv: []string{"true"}})
	es := readLines(t, root)
	if len(es) != 1 || es[0].Prog != "dmzd serve" || es[0].Kind != "exec" || es[0].Argv[0] != "systemctl" {
		t.Errorf("got %+v", es)
	}
	if len(inner.Log) != 3 {
		t.Errorf("every command runs: %v", inner.Log)
	}
}

func TestRead_RLOG12_FiltersBySinceAndOp(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	clk := clock()
	a := Open(root, noEnv, "dmzctl", []string{"apply"}, clk)
	a.End(0)
	b := Open(root, noEnv, "dmzctl", []string{"confirm"}, clk)
	b.End(0)
	all, err := Read(root, time.Time{}, "")
	if err != nil || len(all) != 4 {
		t.Fatalf("all: %d %v", len(all), err)
	}
	one, _ := Read(root, time.Time{}, all[2].Op)
	if len(one) != 2 || one[0].Argv[0] != "confirm" {
		t.Errorf("by op: %+v", one)
	}
	none, _ := Read(root, t0.Add(time.Hour), "")
	if len(none) != 0 {
		t.Errorf("since: %+v", none)
	}
	if s := Format(all[0]); !strings.Contains(s, "start") || !strings.Contains(s, "dmzctl apply") {
		t.Errorf("format: %q", s)
	}
}

// R-LOG-12, Q-HA-57 B (owner, 2026-12-11: "Diagnostics and troubleshooting require the data. Just be sure it won't fill/overflow the space.").
// TestSpool_RLOG12_TheFailoverWritesRunNotTheDisk: a run with DMZ_JOURNAL_SPOOL=1 (keepalived's scripts) writes its lines to the spool in
// /run and nothing under the disk journal; the next ordinary run moves them into the day file, and `journal show` sees them before that.
func TestSpool_RLOG12_TheFailoverWritesRunNotTheDisk(t *testing.T) {
	root := t.TempDir()
	if err := SwitchOn(root, t0, "test"); err != nil {
		t.Fatal(err)
	}
	j := Open(root, envOf(map[string]string{"DMZ_JOURNAL_SPOOL": "1"}), "dmzctl", []string{"dmzctl", "conn", "nat-heal"}, clock())
	j.Event("step", "heal")
	j.End(0)
	if _, err := os.Stat(filepath.Join(root, Dir)); err == nil {
		t.Fatal("the failover's run touched the disk journal")
	}
	if got := readSpool(t, root); len(got) != 3 || got[0].Kind != "start" || got[2].Kind != "end" {
		t.Fatalf("spool: %+v", got)
	}
	if got, _ := Read(root, time.Time{}, j.Op()); len(got) != 3 {
		t.Errorf("journal show does not see the spooled lines: %d", len(got))
	}
	k := Open(root, noEnv, "dmzctl", []string{"dmzctl", "status"}, clock()) // an ordinary run drains first
	k.End(0)
	if _, err := os.Stat(filepath.Join(root, Spool)); err == nil {
		t.Error("the spool is still there after an ordinary run")
	}
	var ops []string
	for _, e := range readLines(t, root) {
		ops = append(ops, e.Op+":"+e.Kind)
	}
	if want := []string{j.Op() + ":start", j.Op() + ":step", j.Op() + ":end", k.Op() + ":start", k.Op() + ":end"}; strings.Join(ops, " ") != strings.Join(want, " ") {
		t.Errorf("disk journal %v, want %v", ops, want)
	}
	if got, _ := Read(root, time.Time{}, j.Op()); len(got) != 3 {
		t.Errorf("after the drain journal show has %d lines of the failover's run (counted twice or lost)", len(got))
	}
}

// TestSpool_RLOG12_NeverPastItsCap: the spool never grows past SpoolMax; the lines it cannot take are counted, and the drain writes one line
// that says how many were dropped.
func TestSpool_RLOG12_NeverPastItsCap(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	big := strings.Repeat("x", 4000)
	j := Open(root, envOf(map[string]string{"DMZ_JOURNAL_SPOOL": "1"}), "dmzctl", nil, clock())
	n := 2 * SpoolMax / 4000
	for i := 0; i < n; i++ {
		j.Event("step", big)
	}
	fi, err := os.Stat(filepath.Join(root, Spool))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > SpoolMax {
		t.Fatalf("the spool is %d bytes, past its cap %d", fi.Size(), SpoolMax)
	}
	kept := len(readSpool(t, root))
	d, _ := os.ReadFile(filepath.Join(root, Spool) + ".dropped")
	if kept == 0 || strings.TrimSpace(string(d)) != strconv.Itoa(n+1-kept) {
		t.Fatalf("kept %d of %d lines, dropped count %q", kept, n+1, d)
	}
	Drain(root, t0.Add(time.Hour))
	var note string
	for _, e := range readLines(t, root) {
		if e.Kind == "spool" {
			note = e.Msg
		}
	}
	if !strings.HasPrefix(note, strconv.Itoa(n+1-kept)+" lines of the failover's journal were dropped") {
		t.Errorf("no line says what was dropped: %q", note)
	}
	if _, err := os.Stat(filepath.Join(root, Spool) + ".dropped"); err == nil {
		t.Error("the dropped count survives the drain")
	}
}

// TestSpool_RLOG12_DrainWhileWritingLosesNothing: writers and drains at the same time; every line ends in the disk journal exactly once.
func TestSpool_RLOG12_DrainWhileWritingLosesNothing(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	const writers, each = 8, 200
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j := Open(root, envOf(map[string]string{"DMZ_JOURNAL_SPOOL": "1"}), "dmzctl", nil, clock())
			for i := 0; i < each; i++ {
				j.Event("step", strconv.Itoa(i))
			}
		}()
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				Drain(root, t0)
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-done
	Drain(root, t0)
	steps := 0
	for _, e := range readLines(t, root) {
		if e.Kind == "step" {
			steps++
		}
	}
	if steps != writers*each {
		t.Errorf("%d step lines in the disk journal, want %d", steps, writers*each)
	}
}

// TestSpool_RLOG12_AHalfDoneDrainIsFinished: a claimed file left by a drain that stopped is moved by the next, before a new claim.
func TestSpool_RLOG12_AHalfDoneDrainIsFinished(t *testing.T) {
	root := t.TempDir()
	_ = SwitchOn(root, t0, "test")
	sp := filepath.Join(root, Spool)
	_ = os.MkdirAll(filepath.Dir(sp), 0o755)
	b, _ := json.Marshal(Entry{Time: t0, Op: "left", Kind: "step", Prog: "dmzctl"})
	_ = os.WriteFile(sp+".draining", append(b, '\n'), 0o600)
	Drain(root, t0)
	if got := readLines(t, root); len(got) != 1 || got[0].Op != "left" {
		t.Errorf("the claimed lines were not moved: %+v", got)
	}
	if _, err := os.Stat(sp + ".draining"); err == nil {
		t.Error("the claimed file is still there")
	}
}

func readSpool(t *testing.T, root string) []Entry {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, Spool))
	if err != nil {
		t.Fatal(err)
	}
	var out []Entry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e Entry
		if json.Unmarshal([]byte(ln), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}
