// SPDX-License-Identifier: GPL-2.0-only

package diag

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/anon"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

type env struct {
	t        *testing.T
	root     string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, root: t.TempDir(), out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}}
	Sleep = func(time.Duration) {}
	timeSecond = 0
	t.Cleanup(func() { Sleep = time.Sleep; timeSecond = time.Second; textHook = nil })
	e.write("etc/hostname", "fw-main.example.net\n")
	e.write("etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	e.write("sys/class/dmi/id/product_serial", "SER-123456\n")
	e.write("sys/class/dmi/id/product_name", "KVM Router\n")
	e.write("proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 password=hunter2\n")
	e.write("proc/stat", "cpu  100 0 100 800 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0\n")
	e.write("proc/interrupts", "           CPU0\n 24:        100   PCI-MSI  virtio0-input.0\n")
	e.write("proc/net/softnet_stat", "00000010 00000000 00000000\n")
	e.write("proc/net/dev", "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  ens3: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n")
	e.write("sys/class/net/ens3/statistics/rx_bytes", "1000\n")
	e.run.On(`^ethtool -S ens3$`, apply.Result{Stdout: "NIC statistics:\n     rx_queue_0_packets: 123\n"})
	e.run.On(`^ip addr$`, apply.Result{Stdout: "2: ens3: <UP>\n    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n    inet 198.51.100.7/24 scope global ens3\n"})
	e.run.On(`^dmesg -T$`, apply.Result{Stdout: "[Tue] virtio_net virtio0 ens3: renamed from eth0 on fw-main\n"})
	return e
}

func (e *env) write(rel, text string) {
	e.t.Helper()
	p := filepath.Join(e.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: time.Now, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{spec()}}, append([]string{"diag"}, args...))
}

// archive reads a report back: file name to text.
func archive(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out[h.Name] = string(b)
	}
}

// R-CLI-41: the archive holds a manifest, the numbers and one file per item that exists; items that are missing or fail are in the manifest as such
// and stop nothing; the command only reads.
func TestDiag_RCLI41_CollectsAndSurvivesMissing(t *testing.T) {
	e := newEnv(t)
	out := filepath.Join(e.root, "r.tar.gz")
	if rc := e.ctl("--sample", "0", "--out", out); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	a := archive(t, out)
	for _, want := range []string{"manifest.json", "report.json", "system/cmdline.txt"} {
		if _, ok := a[want]; !ok {
			t.Errorf("missing %s in %v", want, keys(a))
		}
	}
	var m Manifest
	if err := json.Unmarshal([]byte(a["manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	by := map[string]Entry{}
	for _, it := range m.Items {
		by[it.Name] = it
	}
	if !by["system/cmdline"].OK || by["memory/meminfo"].OK || by["memory/meminfo"].Error == "" {
		t.Errorf("manifest: cmdline %+v, meminfo (absent) %+v", by["system/cmdline"], by["memory/meminfo"])
	}
	if a["net/ens3/ethtool-S.txt"] == "" || a["net/ens3/statistics.txt"] == "" || a["cmd/ip-addr.txt"] == "" {
		t.Errorf("items missing: %v", keys(a))
	}
	// read-only: nothing but reading tools ran
	for _, l := range e.run.Log {
		if strings.Contains(l, " set ") || strings.Contains(l, "apply") || strings.HasPrefix(l, "systemctl restart") {
			t.Errorf("a command that changes state ran: %s", l)
		}
	}
	// secrets are redacted even without --anonymize
	if strings.Contains(a["system/cmdline.txt"], "hunter2") {
		t.Errorf("a secret is in the raw report: %s", a["system/cmdline.txt"])
	}
	// raw mode keeps the serial and the machine id
	if a["system/dmi-product_serial.txt"] == "" || a["system/machine-id.txt"] == "" {
		t.Errorf("the raw report lacks the serial or the machine id: %v", keys(a))
	}
}

func keys(m map[string]string) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	return k
}

// R-CLI-41: the sampling puts rates and the CPU timing history in report.json.
func TestDiag_RCLI41_SampleRates(t *testing.T) {
	e := newEnv(t)
	n := 0
	Sleep = func(time.Duration) {
		n++
		e.write("proc/stat", "cpu  "+itoa(100+50*n)+" 0 100 "+itoa(800+50*n)+" 0 0 0 0\ncpu0 "+itoa(100+50*n)+" 0 100 "+itoa(800+50*n)+" 0 0 0 0\n")
		e.write("proc/interrupts", "           CPU0\n 24:        "+itoa(100+1000*n)+"   PCI-MSI  virtio0-input.0\n")
		e.write("proc/net/dev", "Inter-|\n face |\n  ens3: "+itoa(1000+500*n)+" 10 0 0 0 0 0 0 "+itoa(2000+100*n)+" 20 0 0 0 0 0 0\n")
	}
	rep := Collect(&cli.Ctx{Env: func(k string) string { return map[string]string{"DMZ_ROOT": e.root}[k] }, Runner: e.run, Now: time.Now, Ctx: context.Background()},
		Options{Sample: 4})
	if n != 4 {
		t.Fatalf("slept %d times, want 4", n)
	}
	series, _ := rep.Numbers["cpu_busy_percent_per_second"].([]map[string]float64)
	if len(series) != 4 || series[0]["cpu0"] != 50 {
		t.Errorf("timing history: %v (want 4 readings of 50 %% busy: 50 user of 100)", series)
	}
	irq, _ := rep.Numbers["interrupts_per_second"].(map[string]float64)
	if irq["24 PCI-MSI virtio0-input.0"] != 1000 {
		t.Errorf("interrupt rate: %v", irq)
	}
	dev, _ := rep.Numbers["devices"].(map[string]map[string]float64)
	if dev["ens3"]["rx_bytes_per_second"] != 500 || dev["ens3"]["tx_bytes_per_second"] != 100 {
		t.Errorf("device rates: %v", dev)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// R-CLI-42: an anonymized archive has no raw MAC, address or host name anywhere, no serial and no machine id, and the keep-map is private.
func TestDiag_RCLI42_Anonymized(t *testing.T) {
	e := newEnv(t)
	out, km := filepath.Join(e.root, "r.tar.gz"), filepath.Join(e.root, "map.json")
	if rc := e.ctl("--anonymize", "--sample", "0", "--out", out, "--keep-map", km); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	a := archive(t, out)
	all := strings.Join(values(a), "\n")
	for _, raw := range []string{"12:34:56", "198.51.100.7", "fw-main", "example.net", "SER-123456", "0123456789abcdef", "hunter2"} {
		if strings.Contains(all, raw) {
			t.Errorf("%q is in the anonymized archive", raw)
		}
	}
	if !strings.Contains(all, "52:54:00:") || !strings.Contains(a["manifest.json"], `"anonymized": true`) {
		t.Errorf("the vendor prefix or the manifest flag is missing")
	}
	if _, ok := a["system/machine-id.txt"]; ok {
		t.Error("the machine id was collected")
	}
	if st, err := os.Stat(km); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("keep-map: %v %v", st, err)
	}
	if b, _ := os.ReadFile(km); !strings.Contains(string(b), "fw-main") {
		t.Errorf("keep-map does not say what name-1 was: %s", b)
	}
	// strict hides the vendor prefix
	e.ctl("--anonymize", "--strict", "--sample", "0", "--out", out)
	if strings.Contains(strings.Join(values(archive(t, out)), "\n"), "52:54:00:") {
		t.Error("strict kept the vendor prefix")
	}
}

func values(m map[string]string) []string {
	var v []string
	for _, s := range m {
		v = append(v, s)
	}
	return v
}

// R-CLI-42: when the anonymizer misses something the leak scan stops the report: an error, no archive.
func TestDiag_RCLI42_LeakStopsTheReport(t *testing.T) {
	e := newEnv(t)
	textHook = func(name, text string, a *anon.Anonymizer) string {
		if name == "cmd/ip-addr" {
			a.Text(text) // the anonymizer saw the identifiers...
			return text  // ...and a bug let the raw text through
		}
		return a.Text(text)
	}
	out := filepath.Join(e.root, "r.tar.gz")
	if rc := e.ctl("--anonymize", "--sample", "0", "--out", out); rc == 0 {
		t.Fatal("a leaking report was written")
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the archive exists")
	}
	msg := e.err.String()
	if !strings.Contains(msg, "mac in cmd/ip-addr") || strings.Contains(msg, "198.51.100.7") || strings.Contains(msg, "12:34:56") {
		t.Errorf("the error should name the kinds and the item, never a value: %s", msg)
	}
}

// R-CLI-41: a tool that exits non-zero but printed its report (sysctl -a over unreadable keys) counts as collected, with the exit status noted.
func TestDiag_RCLI41_NonZeroWithOutputIsKept(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^sysctl -a$`, apply.Result{Code: 255, Stdout: "net.ipv4.ip_forward = 1\n", Stderr: "sysctl: permission denied on key"})
	out := filepath.Join(e.root, "r.tar.gz")
	if rc := e.ctl("--sample", "0", "--out", out); rc != 0 {
		t.Fatal(e.err.String())
	}
	a := archive(t, out)
	var m Manifest
	_ = json.Unmarshal([]byte(a["manifest.json"]), &m)
	for _, it := range m.Items {
		if it.Name == "cmd/sysctl--a" {
			if !it.OK || !strings.Contains(it.Error, "255") || !strings.Contains(a["cmd/sysctl--a.txt"], "ip_forward") {
				t.Errorf("%+v", it)
			}
			return
		}
	}
	t.Error("no sysctl item")
}

func hasLog(e *env, sub string) bool {
	for _, l := range e.run.Log {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// R-CLI-100: --since gives a window: the whole journal in UTC with microseconds, the kernel, the previous boot, and the state a failover test reads;
// the sampling is off.
func TestDiag_RCLI100_WindowCollectsTheJournal(t *testing.T) {
	e := newEnv(t)
	out := filepath.Join(e.root, "w.tar.gz")
	e.run.On(`^journalctl .*--since -5m`, apply.Result{Stdout: "Dec 04 03:23:54.066241 fw-main Keepalived_vrrp[541]: (DMZ) sent 0 priority\n"})
	if rc := e.ctl("--since", "-5m", "--out", out); rc != 0 { // the form the help names; "5m" reads the same (field 2026-12-31: "-2h" was refused as a flag)
		t.Fatalf("rc %d %s", rc, e.err)
	}
	a := archive(t, out)
	var mm Manifest
	if err := json.Unmarshal([]byte(a["manifest.json"]), &mm); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, it := range mm.Items {
		listed[it.Name] = true
	}
	for _, want := range []string{"window/journal-all", "window/journal-kernel", "window/journal-prevboot", "window/boots", "window/state-ip--br-addr", "window/state-dmzctl-ha-status"} {
		if !listed[want] {
			t.Errorf("manifest lacks %s", want)
		}
	}
	if !strings.Contains(a["window/journal-all.txt"], "sent 0 priority") {
		t.Errorf("the journal text is not in the archive: %q", a["window/journal-all.txt"])
	}
	if !hasLog(e, "conntrackd -C "+paths.ConntrackdConf+" -s") { // dmzd's conntrackd.conf, not conntrackd's default (field 2026-12-31: "can't connect")
		t.Error("conntrackd -s without dmzd's -C")
	}
	if !hasLog(e, "journalctl --no-pager --utc -o short-precise --since -5m") || !hasLog(e, "-k") || !hasLog(e, "-b -1") {
		t.Errorf("journalctl arguments: %v", e.run.Log)
	}
	var m Manifest
	if err := json.Unmarshal([]byte(a["manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	if m.Since != "-5m" || m.SampleSecs != 0 {
		t.Errorf("manifest window %q, sample %d", m.Since, m.SampleSecs)
	}
}

// R-CLI-100: start records the time, status shows it, stop collects from the mark and clears it.
func TestDiag_RCLI100_StartStop(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("start"); rc != 0 || !strings.Contains(e.out.String(), "window open since") {
		t.Fatalf("start rc %d out %q err %q", rc, e.out, e.err)
	}
	mark, err := os.ReadFile(filepath.Join(e.root, "var/lib/dmz/diag-mark"))
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(mark)), " UTC") {
		t.Fatalf("the mark: %q %v", mark, err)
	}
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), strings.TrimSpace(string(mark))) {
		t.Errorf("status: rc %d %q", rc, e.out)
	}
	out := filepath.Join(e.root, "s.tar.gz")
	if rc := e.ctl("stop", "--out", out); rc != 0 {
		t.Fatalf("stop rc %d %s", rc, e.err)
	}
	if !hasLog(e, "--since "+strings.TrimSpace(string(mark))) {
		t.Errorf("stop did not read from the mark %q: %v", mark, e.run.Log)
	}
	if _, err := os.Stat(filepath.Join(e.root, "var/lib/dmz/diag-mark")); err == nil {
		t.Errorf("the mark is still there after stop")
	}
	if a := archive(t, out); a["window/journal-all.txt"] == "" && a["manifest.json"] == "" {
		t.Errorf("empty archive")
	}
}

// R-CLI-100: stop with no window open fails and says what to run.
func TestDiag_RCLI100_StopWithoutStart(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("stop", "--out", filepath.Join(e.root, "x.tar.gz")); rc == 0 || !strings.Contains(e.err.String(), "dmzctl diag start") {
		t.Errorf("rc %d err %q", rc, e.err)
	}
}

func TestNormTime_RCLI100(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"5m", "-5m"}, {"-5m", "-5m"}, {"2h", "-2h"}, {"30s", "-30s"}, {"1d", "-1d"},
		{"2026-12-03 19:20:00", "2026-12-03 19:20:00"}, {" now ", "now"}, {"", ""}, {"m", "m"},
	} {
		if got := normTime(tc.in); got != tc.want {
			t.Errorf("normTime(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// R-CLI-114: the archive holds dmzd's own records, the newest days of the operations journal and the run logs, anonymized like the rest.
func TestDiag_RCLI114_CollectsDmzdLogs(t *testing.T) {
	e := newEnv(t)
	out := filepath.Join(e.root, "r.tar.gz")
	// no journal yet: said so in the manifest, never a stop
	if rc := e.ctl("--sample", "0", "--out", out); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if m := archive(t, out)["manifest.json"]; !strings.Contains(m, "the operations journal is off or empty") {
		t.Errorf("a missing journal is not named in the manifest:\n%s", m)
	}
	old := time.Now().Add(-96 * time.Hour)
	for i, d := range []string{"2026-12-06", "2026-12-07", "2026-12-08", "2026-12-09"} {
		e.write("var/log/dmz/journal/"+d+".jsonl", `{"op":"a1","argv":["dmzctl","bootstrap"],"host":"fw-main","addr":"198.51.100.7"}`+"\n")
		_ = os.Chtimes(filepath.Join(e.root, "var/log/dmz/journal/"+d+".jsonl"), old.Add(time.Duration(i)*24*time.Hour), old.Add(time.Duration(i)*24*time.Hour))
	}
	e.write("var/log/dmz/bootstrap-20261209-145008.log", "# dmzctl bootstrap --join dmzpair1.<redacted>\nlogging in to the primary as admin@198.51.100.7\nrefused  secrets  sealed on fw-main\n# exit 1\n")
	e.write("var/log/dmz/ha-peer-20261209-160445.log", "Done: both nodes reach each other's API\n")
	if rc := e.ctl("--anonymize", "--sample", "0", "--out", out); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	a := archive(t, out)
	for _, want := range []string{"dmz/journal/2026-12-07.txt", "dmz/journal/2026-12-08.txt", "dmz/journal/2026-12-09.txt", "dmz/logs/bootstrap-20261209-145008.txt", "dmz/logs/ha-peer-20261209-160445.txt"} {
		if _, ok := a[want]; !ok {
			t.Errorf("%s is not in the archive", want)
		}
	}
	if _, ok := a["dmz/journal/2026-12-06.txt"]; ok {
		t.Error("more than the newest three journal days were collected")
	}
	b := a["dmz/logs/bootstrap-20261209-145008.txt"]
	if !strings.Contains(b, "refused  secrets") || !strings.Contains(b, "# exit 1") || strings.Contains(b, "198.51.100.7") || strings.Contains(b, "fw-main") {
		t.Errorf("the run log must be there, anonymized:\n%s", b)
	}
}

// TestDiag_RCLI100_NotApplicableIsNotAFailure (field 2026-12-31): a VM's missing DMI and thermal files, no sensors and a virtual interface's
// ethtool answers are not applicable, not failures; a command that cannot reach its daemon is a failure.
func TestDiag_RCLI100_NotApplicableIsNotAFailure(t *testing.T) {
	for _, c := range []struct {
		e  Entry
		na bool
	}{
		{Entry{Source: "/sys/class/dmi/id/board_name", Error: "open /sys/class/dmi/id/board_name: no such file or directory"}, true},
		{Entry{Source: "/sys/class/thermal/thermal_zone*/temp", Error: "no file matches /sys/class/thermal/thermal_zone*/temp"}, true},
		{Entry{Source: "sensors", Error: "sensors: No sensors found!"}, true},
		{Entry{Source: "ethtool -g wgha0", Error: "ethtool -g wgha0: netlink error: Operation not supported"}, true},
		{Entry{Source: "ethtool -S wan0", Error: "ethtool -S wan0: no stats available"}, true},
		{Entry{Source: "conntrackd -s", Error: "conntrackd -s: [ERROR] can't connect: is conntrackd running?"}, false},
		{Entry{Source: "/etc/dmz/node.yml", Error: "open /etc/dmz/node.yml: no such file or directory"}, false},
	} {
		if got := NotApplicable(c.e); got != c.na {
			t.Errorf("%s: not applicable %v, want %v", c.e.Error, got, c.na)
		}
	}
}
