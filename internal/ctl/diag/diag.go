// SPDX-License-Identifier: GPL-2.0-only

// Package diag is `dmzctl diag` (R-CLI-41, R-CLI-42, Q-DIAG-1): one read-only archive of hardware and runtime detail, optionally anonymized.
package diag

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/anon"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/mcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func init() { cli.Register(spec()) }

func spec() *cli.Spec {
	return &cli.Spec{
		Name: "diag", Root: cli.RootYes,
		Help: "collect hardware and runtime detail into one archive (read-only; --anonymize strips identities)",
		Desc: "Collects the system, CPU, memory, interrupt, network device, conntrack, sysctl and dmzd state into a .tar.gz with a manifest. One item that fails " +
			"or is missing never stops the report. --anonymize replaces MAC and IP addresses (prefix-preserving) and names; the report is not written if a raw identifier is left.",
		Flags: []*cli.Flag{
			{Names: []string{"--anonymize"}, Dest: "anonymize", Kind: cli.Bool, Help: "strip MAC and IP addresses, host names and serials"},
			{Names: []string{"--strict"}, Dest: "strict", Kind: cli.Bool, Help: "with --anonymize, hide the MAC vendor prefix too"},
			{Names: []string{"--sample"}, Dest: "sample", Kind: cli.Int, Default: "10", Help: "seconds of CPU, interrupt and counter sampling (0: one reading)"},
			{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "FILE", Help: "the archive (default dmz-diag-<time>.tar.gz here)"},
			{Names: []string{"--since"}, Dest: "since", Kind: cli.String, Metavar: "TIME", Help: "also collect the journal of this window (-5m, 2h, or a local time); no sampling (R-CLI-100)"},
			{Names: []string{"--until"}, Dest: "until", Kind: cli.String, Metavar: "TIME", Help: "with --since, the end of the window (default now)"},
			{Names: []string{"--keep-map"}, Dest: "keepmap", Kind: cli.String, Metavar: "FILE", Help: "with --anonymize, write which names were replaced to FILE (mode 0600)"},
		},
		Run: Run,
		Subs: []*cli.Spec{
			{Name: "start", Help: "mark the start of a test window (R-CLI-100)", Run: markStart},
			{Name: "stop", Help: "collect everything since the mark into one archive and clear the mark (R-CLI-100)", Run: stopRun, Flags: []*cli.Flag{
				{Names: []string{"--anonymize"}, Dest: "anonymize", Kind: cli.Bool, Help: "strip MAC and IP addresses, host names and serials"},
				{Names: []string{"--strict"}, Dest: "strict", Kind: cli.Bool, Help: "with --anonymize, hide the MAC vendor prefix too"},
				{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "FILE", Help: "the archive (default dmz-diag-<time>.tar.gz here)"},
				{Names: []string{"--keep-map"}, Dest: "keepmap", Kind: cli.String, Metavar: "FILE", Help: "with --anonymize, write which names were replaced to FILE (mode 0600)"},
			}},
			{Name: "status", Help: "is a window open, and since when", Run: markStatus},
		},
	}
}

// Sleep is replaced by tests.
var Sleep = time.Sleep

// Options of one report.
type Options struct {
	Anonymize, Strict bool
	Sample            int
	Since, Until      string // a journal window (R-CLI-100); empty Since: no window
}

// Entry is one line of the manifest.
type Entry struct {
	Name     string  `json:"name"`
	Source   string  `json:"source"`
	OK       bool    `json:"ok"`
	Error    string  `json:"error,omitempty"`
	Seconds  float64 `json:"seconds"`
	Bytes    int     `json:"bytes"`
	Dropped  bool    `json:"dropped,omitempty"`
	RootOnly bool    `json:"root_only,omitempty"`
}

// Manifest says what the report is and what happened to each item.
type Manifest struct {
	Version    string    `json:"dmzd_version"`
	Time       time.Time `json:"time"`
	Anonymized bool      `json:"anonymized"`
	Strict     bool      `json:"strict,omitempty"`
	SampleSecs int       `json:"sample_seconds"`
	Since      string    `json:"window_since,omitempty"`
	Until      string    `json:"window_until,omitempty"`
	Items      []Entry   `json:"items"`
}

// NotApplicable is an item that failed because the machine has no such thing (a VM's missing DMI, thermal or cpufreq files, no sensors, a
// virtual interface without rings, channels, coalescing or NIC statistics): not a gap in the report. The summary counts these apart from the
// real failures (field 2026-12-31: the summary's "missing or failed" read as missing tools).
func NotApplicable(e Entry) bool {
	for _, s := range []string{"Operation not supported", "no stats available", "No sensors found", "no file matches /sys/"} {
		if strings.Contains(e.Error, s) {
			return true
		}
	}
	return strings.HasPrefix(e.Source, "/sys/") && strings.Contains(e.Error, "no such file or directory")
}

// Report is the collected text by item name, the manifest and the numbers.
type Report struct {
	Manifest Manifest
	Files    map[string]string
	Numbers  map[string]any
}

type collector struct {
	c   *cli.Ctx
	opt Options
	rep *Report
}

func (k *collector) add(name, source, text string, err error, started time.Time, root bool) {
	e := Entry{Name: name, Source: source, OK: err == nil, Seconds: k.c.Now().Sub(started).Seconds(), Bytes: len(text), RootOnly: root}
	if err != nil {
		e.Error = err.Error()
	}
	if text != "" {
		k.rep.Files[name] = text
	}
	k.rep.Manifest.Items = append(k.rep.Manifest.Items, e)
}

// file reads a file below the root; a missing file is a failed entry, never a stop.
func (k *collector) file(name, path string, root bool) {
	t0 := k.c.Now()
	b, err := os.ReadFile(k.c.RP(path))
	k.add(name, path, string(b), err, t0, root)
}

func (k *collector) cmd(name string, timeout time.Duration, argv ...string) {
	t0 := k.c.Now()
	r := k.c.ExecRaw(timeout, apply.Cmd{Argv: argv})
	text := r.Stdout
	if r.Stderr != "" && r.Err != nil {
		text += "\n# stderr: " + strings.TrimSpace(r.Stderr) + "\n"
	}
	err := r.Err
	var ee *cli.ExitError
	if errors.As(err, &ee) && strings.TrimSpace(r.Stdout) != "" { // `sysctl -a` exits 255 over keys it may not read; what it printed is the report
		k.add(name, strings.Join(argv, " "), text, nil, t0, false)
		k.rep.Manifest.Items[len(k.rep.Manifest.Items)-1].Error = fmt.Sprintf("exit status %d, output kept", ee.Code)
		return
	}
	k.add(name, strings.Join(argv, " "), text, err, t0, false)
}

// glob joins the files a pattern matches into one text, "path: content" per file.
func (k *collector) glob(name, pattern string) {
	t0 := k.c.Now()
	ms, _ := filepath.Glob(k.c.RP(pattern))
	sort.Strings(ms)
	var b strings.Builder
	for _, m := range ms {
		if d, err := os.ReadFile(m); err == nil {
			fmt.Fprintf(&b, "%s: %s\n", strings.TrimPrefix(m, strings.TrimRight(k.c.Root(), "/")), strings.TrimSpace(string(d)))
		}
	}
	var err error
	if len(ms) == 0 {
		err = fmt.Errorf("no file matches %s", pattern)
	}
	k.add(name, pattern, b.String(), err, t0, false)
}

func (k *collector) devices() []string {
	ents, _ := os.ReadDir(k.c.RP("/sys/class/net"))
	var out []string
	for _, e := range ents {
		if e.Name() != "lo" {
			out = append(out, e.Name())
		}
	}
	return out
}

// Collect gathers the report. It reads only.
func Collect(c *cli.Ctx, opt Options) *Report {
	rep := &Report{Files: map[string]string{}, Numbers: map[string]any{}}
	rep.Manifest = Manifest{Version: version.Version, Time: c.Now().UTC(), Anonymized: opt.Anonymize, Strict: opt.Strict, SampleSecs: opt.Sample}
	k := &collector{c: c, opt: opt, rep: rep}

	for _, f := range []struct{ name, path string }{
		{"system/proc-version", "/proc/version"}, {"system/cmdline", "/proc/cmdline"}, {"system/os-release", "/etc/os-release"},
		{"system/cpuinfo", "/proc/cpuinfo"}, {"system/modules", "/proc/modules"}, {"system/uptime", "/proc/uptime"}, {"system/loadavg", "/proc/loadavg"},
		{"memory/meminfo", "/proc/meminfo"}, {"memory/vmstat", "/proc/vmstat"}, {"memory/buddyinfo", "/proc/buddyinfo"},
		{"memory/pressure-cpu", "/proc/pressure/cpu"}, {"memory/pressure-memory", "/proc/pressure/memory"}, {"memory/pressure-io", "/proc/pressure/io"},
		{"cpu/stat", "/proc/stat"}, {"cpu/schedstat", "/proc/schedstat"},
		{"irq/interrupts", "/proc/interrupts"}, {"irq/softirqs", "/proc/softirqs"},
		{"net/softnet_stat", "/proc/net/softnet_stat"}, {"net/dev", "/proc/net/dev"}, {"net/snmp", "/proc/net/snmp"}, {"net/netstat", "/proc/net/netstat"},
	} {
		k.file(f.name, f.path, false)
	}
	k.file("memory/slabinfo", "/proc/slabinfo", true)
	for _, d := range []string{"product_name", "sys_vendor", "board_name", "board_vendor", "bios_version", "bios_date"} {
		k.file("system/dmi-"+d, "/sys/class/dmi/id/"+d, false)
	}
	if !opt.Anonymize { // serial numbers and the machine UUID identify the box
		for _, d := range []string{"product_serial", "product_uuid", "board_serial", "chassis_serial"} {
			k.file("system/dmi-"+d, "/sys/class/dmi/id/"+d, true)
		}
		k.file("system/machine-id", "/etc/machine-id", false)
	}
	k.glob("cpu/frequency-governor", "/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor")
	k.glob("cpu/thermal", "/sys/class/thermal/thermal_zone*/temp")
	k.glob("irq/affinity", "/proc/irq/*/smp_affinity_list")
	k.glob("net/rps-xps", "/sys/class/net/*/queues/*/[rx]ps_cpus")
	k.glob("net/rps-flow", "/sys/class/net/*/queues/*/rps_flow_cnt")
	for _, c := range [][]string{
		{"uname", "-a"}, {"lscpu"}, {"lspci", "-nnvv"}, {"numactl", "--hardware"}, {"sensors"},
		{"ip", "-s", "-s", "link"}, {"ip", "addr"}, {"ip", "route"}, {"ip", "-6", "route"}, {"ip", "rule"},
		{"nft", "list", "ruleset"}, {"conntrack", "-S"}, {"conntrack", "-C"}, {"sysctl", "-a"},
		{"systemctl", "is-active", "irqbalance"}, {"systemctl", "list-units", "--no-pager", "dmz*", "keepalived*", "conntrackd*", "kea*", "bird*"},
		{"dmzctl", "status"}, {"dmzctl", "doctor"}, {"dmzctl", "ha", "status"}, {"dmzctl", "ha", "history"},
		{"journalctl", "-u", "dmzd", "-n", "200", "--no-pager"}, {"dmesg", "-T"},
	} {
		k.cmd("cmd/"+strings.Join(c, "-"), 30*time.Second, c...)
	}
	for _, d := range k.devices() {
		for _, a := range [][]string{{"-i"}, {"-k"}, {"-g"}, {"-l"}, {"-c"}, {"-S"}} {
			k.cmd("net/"+d+"/ethtool"+a[0], 15*time.Second, "ethtool", a[0], d)
		}
		k.glob("net/"+d+"/statistics", "/sys/class/net/"+d+"/statistics/*")
	}
	k.dmzLogs()
	if opt.Since != "" {
		k.window(opt.Since, opt.Until)
	}
	k.sample()
	return rep
}

// dmzLogs adds dmzd's own records (R-CLI-114): the newest days of the operations journal (R-LOG-12) and the newest run logs of bootstrap, `ha add`
// and `ha peer setup`. They go through the same redaction and anonymizer as every item. A journal that is off is said so, as one missing item.
func (k *collector) dmzLogs() {
	newest := func(pattern string, n int) []string {
		ms, _ := filepath.Glob(k.c.RP(pattern))
		type f struct {
			p string
			t time.Time
		}
		var fs []f
		for _, m := range ms {
			if fi, err := os.Stat(m); err == nil && fi.Mode().IsRegular() {
				fs = append(fs, f{m, fi.ModTime()})
			}
		}
		sort.Slice(fs, func(i, j int) bool { return fs[i].t.After(fs[j].t) || fs[i].t.Equal(fs[j].t) && fs[i].p > fs[j].p })
		var out []string
		for i := 0; i < len(fs) && i < n; i++ {
			out = append(out, fs[i].p)
		}
		return out
	}
	trim := strings.TrimRight(k.c.Root(), "/")
	days := newest(diagJournalDir+"/*.jsonl", diagJournalDays)
	for _, p := range days {
		k.file("dmz/journal/"+strings.TrimSuffix(filepath.Base(p), ".jsonl"), strings.TrimPrefix(p, trim), true)
	}
	if len(days) == 0 {
		k.add("dmz/journal", diagJournalDir, "", fmt.Errorf("the operations journal is off or empty (dmzctl journal on records the next runs)"), k.c.Now(), true)
	}
	for _, p := range newest(diagLogDir+"/*.log", diagRunLogs) {
		k.file("dmz/logs/"+strings.TrimSuffix(filepath.Base(p), ".log"), strings.TrimPrefix(p, trim), true)
	}
}

// The places and counts of dmzLogs (R-CLI-114).
const (
	diagJournalDir  = "/var/log/dmz/journal"
	diagLogDir      = "/var/log/dmz"
	diagJournalDays = 3
	diagRunLogs     = 20
)

// window adds the journal of the window and the state a failover test reads (R-CLI-100): every unit of the box, the kernel, the previous boot (a node
// that rebooted wrote its last seconds there), the boots, and who holds what now. Times print in UTC with microseconds, so two nodes line up.
func (k *collector) window(since, until string) {
	w := []string{"--no-pager", "--utc", "-o", "short-precise", "--since", since}
	if until != "" {
		w = append(w, "--until", until)
	}
	j := func(name string, extra ...string) {
		k.cmd(name, 120*time.Second, append(append([]string{"journalctl"}, w...), extra...)...)
	}
	j("window/journal-all")
	j("window/journal-kernel", "-k")
	j("window/journal-prevboot", "-b", "-1")
	k.cmd("window/boots", 15*time.Second, "journalctl", "--list-boots", "--no-pager")
	for _, c := range [][]string{
		{"date", "-u"}, {"timedatectl"}, {"chronyc", "tracking"}, {"ip", "-br", "addr"}, {"ip", "-br", "link"}, {"ip", "neigh"}, {"systemctl", "--failed", "--no-pager"},
		{"conntrackd", "-s"}, {"dmzctl", "ha", "status"},
	} {
		argv := c
		if c[0] == "conntrackd" { // dmzd's conntrackd.conf names its socket; without -C conntrackd reads its default file and cannot connect (R-HA-12)
			argv = []string{"conntrackd", "-C", paths.ConntrackdConf, "-s"}
		}
		k.cmd("window/state-"+strings.Join(c, "-"), 30*time.Second, argv...)
	}
}

// markPath is where `dmzctl diag start` keeps the start of a window; it survives a reboot (a failover test often reboots the node).
const markPath = "/var/lib/dmz/diag-mark"

// normTime turns 5m, 2h and 30s into -5m, -2h, -30s, which journalctl reads as "ago"; anything else is given to journalctl as it is.
func normTime(t string) string {
	t = strings.TrimSpace(t)
	if len(t) >= 2 && strings.IndexByte("smhd", t[len(t)-1]) >= 0 {
		if n, err := strconv.Atoi(t[:len(t)-1]); err == nil && n >= 0 && t[0] != '-' && t[0] != '+' {
			return "-" + t
		}
	}
	return t
}

func readMark(c *cli.Ctx) (string, bool) {
	b, err := os.ReadFile(c.RP(markPath))
	m := strings.TrimSpace(string(b))
	return m, err == nil && m != ""
}

func markStart(c *cli.Ctx, a *cli.Args) int {
	if old, ok := readMark(c); ok {
		c.Printf("a window has been open since %s (replaced); run `dmzctl diag stop` to collect it\n", old)
	}
	mark := c.Now().UTC().Format("2006-01-02 15:04:05") + " UTC"
	if err := os.MkdirAll(filepath.Dir(c.RP(markPath)), 0o755); err != nil {
		return c.Fail(err)
	}
	if err := os.WriteFile(c.RP(markPath), []byte(mark+"\n"), 0o644); err != nil {
		return c.Fail(err)
	}
	c.Printf("window open since %s; run the test, then: dmzctl diag stop\n", mark)
	return 0
}

func markStatus(c *cli.Ctx, a *cli.Args) int {
	if m, ok := readMark(c); ok {
		c.Printf("window open since %s\n", m)
	} else {
		c.Printf("no window open (dmzctl diag start opens one)\n")
	}
	return 0
}

// Run is `dmzctl diag`.
func Run(c *cli.Ctx, a *cli.Args) int { return run(c, a, false) }

func stopRun(c *cli.Ctx, a *cli.Args) int { return run(c, a, true) }

func run(c *cli.Ctx, a *cli.Args, stop bool) int {
	out := a.Str("out")
	if out == "" {
		out = "dmz-diag-" + c.Now().UTC().Format("20060102-150405") + ".tar.gz"
	}
	opt := Options{Anonymize: a.Bool("anonymize"), Strict: a.Bool("strict"), Sample: a.Int("sample")}
	if a.Str("since") != "" {
		opt.Since, opt.Until, opt.Sample = normTime(a.Str("since")), normTime(a.Str("until")), 0
	}
	if stop { // `diag stop`: the window is from the mark to now
		m, ok := readMark(c)
		if !ok {
			return c.Failf("no window is open: run `dmzctl diag start` before the test")
		}
		opt.Since, opt.Until, opt.Sample = m, "", 0
	}
	rep := Collect(c, opt)
	rep.Manifest.Since, rep.Manifest.Until = opt.Since, opt.Until
	var mapping map[string]string
	if rep.Manifest.Anonymized {
		var err error
		if mapping, err = Anonymize(c, rep); err != nil {
			return c.Fail(err)
		}
	} else {
		redactAll(rep)
	}
	if err := write(out, rep); err != nil {
		return c.Fail(err)
	}
	if km := a.Str("keepmap"); km != "" && mapping != nil {
		b, _ := json.MarshalIndent(mapping, "", "  ")
		if err := os.WriteFile(km, append(b, '\n'), 0o600); err != nil {
			return c.Fail(err)
		}
	}
	ok, na := 0, 0
	var bad []string
	for _, e := range rep.Manifest.Items {
		switch {
		case e.OK:
			ok++
		case NotApplicable(e):
			na++
		default:
			bad = append(bad, e.Name)
		}
	}
	if stop {
		os.Remove(c.RP(markPath))
	}
	c.Printf("%s: %d items collected, %d not applicable on this machine, %d failed%s (see manifest.json)\n", out, ok, na, len(bad),
		map[bool]string{true: ", anonymized", false: ""}[rep.Manifest.Anonymized])
	if len(bad) > 0 {
		c.Printf("failed: %s\n", strings.Join(bad, ", "))
	}
	return 0
}

// redactAll applies the secret redaction of R-AI-2/3 to every item, anonymized or not.
func redactAll(rep *Report) {
	for n, t := range rep.Files {
		rep.Files[n] = mcp.Redact(t)
	}
}

// textHook lets a test stand in for an anonymizer that misses something; nil in production.
var textHook func(name, text string, a *anon.Anonymizer) string

// Anonymize rewrites every item of the report and refuses (an error, nothing written) when a raw identifier is left. It returns the names replaced.
func Anonymize(c *cli.Ctx, rep *Report) (map[string]string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	a := anon.New(key, rep.Manifest.Strict)
	names := hostNames(c, rep)
	for _, n := range names {
		a.AddName(n)
	}
	var leaks []string
	for _, name := range sortedKeys(rep.Files) {
		t := mcp.Redact(rep.Files[name])
		if textHook != nil {
			t = textHook(name, t, a)
		} else {
			t = a.Text(t)
		}
		rep.Files[name] = t
	}
	for i := range rep.Manifest.Items { // an error text can carry what a tool printed
		rep.Manifest.Items[i].Error = a.Text(rep.Manifest.Items[i].Error)
	}
	// scan after every item is done, so an address first seen late is checked against everything
	for _, name := range sortedKeys(rep.Files) {
		for _, l := range a.Leaks(rep.Files[name]) {
			leaks = append(leaks, fmt.Sprintf("%s in %s", l, name))
		}
	}
	if len(leaks) > 0 {
		return nil, cli.Errorf("not written: the anonymizer left raw identifiers (%s); this is a defect, report it without the archive", strings.Join(leaks, "; "))
	}
	m := map[string]string{}
	for i, n := range names {
		m[fmt.Sprintf("name-%d", i+1)] = n
	}
	return m, nil
}

// hostNames are the names of this box: the host name, its domain and the short form.
func hostNames(c *cli.Ctx, rep *Report) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n != "" && !seen[strings.ToLower(n)] && len(n) > 2 {
			seen[strings.ToLower(n)] = true
			out = append(out, n)
		}
	}
	if b, err := os.ReadFile(c.RP("/etc/hostname")); err == nil {
		add(string(b))
	} else if h, err := os.Hostname(); err == nil && c.Root() == "" {
		add(h)
	}
	for _, n := range append([]string(nil), out...) {
		if i := strings.IndexByte(n, '.'); i > 0 {
			add(n[:i])
		}
	}
	if b, err := os.ReadFile(c.RP("/etc/resolv.conf")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && (f[0] == "search" || f[0] == "domain") {
				for _, d := range f[1:] {
					add(d)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// write puts the manifest, the numbers and every item into a .tar.gz, written whole or not at all.
func write(path string, rep *Report) error {
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	put := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: rep.Manifest.Time}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	mb, _ := json.MarshalIndent(rep.Manifest, "", "  ")
	nb, _ := json.MarshalIndent(rep.Numbers, "", "  ")
	err = put("manifest.json", append(mb, '\n'))
	if err == nil {
		err = put("report.json", append(nb, '\n'))
	}
	for _, n := range sortedKeys(rep.Files) {
		if err != nil {
			break
		}
		err = put(n+".txt", []byte(rep.Files[n]))
	}
	for _, cl := range []func() error{tw.Close, gz.Close, f.Close} {
		if e := cl(); err == nil {
			err = e
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
