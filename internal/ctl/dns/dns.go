// SPDX-License-Identifier: GPL-2.0-only

package dns

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/dnsnames"
	"git.ashbyte.com/Firewallers/dmzd/internal/kea"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// The dnsdist data, lease and console-client files are not below DMZ_ROOT (R-CLI-2); tests replace the variables.
var (
	DataFile   = "/etc/dmz/dns-overrides.lua"
	LeasesFile = "/etc/dmz/dns-leases.lua"
	ClientFile = "/etc/dmz/dns-client.lua"
)

func init() { cli.Register(Spec()) }

func commonFlags() []*cli.Flag {
	return []*cli.Flag{
		{Names: []string{"--since"}, Dest: "since", Kind: cli.String, Default: "1h", Help: "e.g. 15m, 1h, 2d (default 1h; retention is 14d)"},
		{Names: []string{"--client"}, Dest: "client", Kind: cli.String, Help: "client IP"},
		{Names: []string{"--name"}, Dest: "name", Kind: cli.String, Help: "name or parent domain (example.com matches www.example.com)"},
		{Names: []string{"--failed"}, Dest: "failed", Kind: cli.Bool, Help: "only rcode != NOERROR"},
	}
}

// Spec is the `dmzctl dns` command group (R-CLI-22).
func Spec() *cli.Spec {
	forFlag := &cli.Flag{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Metavar: "DURATION", Help: "remove the override again after this long (30m, 2h, 1d)"}
	only := &cli.Flag{Names: []string{"--only"}, Dest: "only", Kind: cli.Append, Metavar: "ZONE", Help: "only these LAN zones see it (default: all); repeat the option for several"}
	return &cli.Spec{Name: "dns", Root: cli.RootYes, Help: "local resolver: overrides, history, top, stats, flush", Subs: []*cli.Spec{
		{Name: "reload", Help: "have dnsdist re-read /etc/dmz/dns-overrides.lua (and the lease names) now", Run: runReload},
		{Name: "leases", Help: "names the active DHCP leases get (zones with register_leases); --sync publishes them",
			Flags: []*cli.Flag{{Names: []string{"--sync"}, Dest: "sync", Kind: cli.Bool, Help: "write /etc/dmz/dns-leases.lua and reload dnsdist"}}, Run: runLeases},
		{Name: "status", Help: "the lease-names daemon: table hash, name and record counts, last reconcile, reloads", Run: runStatus},
		{Name: "reconcile", Help: "have the lease-names daemon read Kea's leases now (repair step; normally event driven)", Run: runReconcile},
		{Name: "override", Help: "host and zone overrides, applied live (no restart)", Subs: []*cli.Spec{
			{Name: "list", Help: "every override", Root: cli.RootConfig, Run: runOverrideList},
			{Name: "host", Help: "answer a name with fixed addresses (and the PTR that goes with it)", Subs: []*cli.Spec{
				{Name: "add", Help: "add or change a host override", Flags: append([]*cli.Flag{only, forFlag}, cli.EditFlags()...),
					Args: []*cli.Arg{{Name: "name", N: cli.One}, {Name: "address", N: cli.Plus, Help: "IPv4 and/or IPv6 addresses"}}, Run: runHostAdd},
				{Name: "rm", Help: "remove a host override", Flags: cli.EditFlags(), Args: []*cli.Arg{{Name: "name", N: cli.One}}, Run: runHostRm},
			}},
			{Name: "zone", Help: "send a whole domain to other servers, or block it", Subs: []*cli.Spec{
				{Name: "add", Help: "add or change a zone override", Flags: append([]*cli.Flag{
					{Names: []string{"--forward"}, Dest: "forward", Kind: cli.Append, Metavar: "SERVER", Help: "resolvers that answer the zone (tried in turn); repeat the option for several"},
					{Names: []string{"--block"}, Dest: "block", Kind: cli.String, Choices: []string{"nxdomain", "refuse"}, Help: "answer NXDOMAIN or REFUSED"},
					{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "IP", Help: "answer every name in the zone with this address"},
					{Names: []string{"--via"}, Dest: "via", Kind: cli.String, Metavar: "TUNNEL", Help: "with --forward: the servers are across this WireGuard tunnel"},
					{Names: []string{"--on-failure"}, Dest: "on-failure", Kind: cli.String, Choices: []string{"servfail", "recurse"}, Help: "with --forward: when no server answers (default servfail)"},
					only, forFlag}, cli.EditFlags()...),
					Args: []*cli.Arg{{Name: "zone", N: cli.One}}, Run: runZoneAdd},
				{Name: "rm", Help: "remove a zone override", Flags: cli.EditFlags(), Args: []*cli.Arg{{Name: "zone", N: cli.One}}, Run: runZoneRm},
			}},
		}},
		{Name: "history", Help: "recent queries", Flags: append(commonFlags(), &cli.Flag{Names: []string{"-n"}, Dest: "n", Kind: cli.Int, Default: "50", Help: "rows to show (0 = all), default 50"}), Run: runHistory},
		{Name: "top", Help: "most queried names / busiest clients", Flags: append(commonFlags(),
			&cli.Flag{Names: []string{"--by"}, Dest: "by", Kind: cli.String, Choices: []string{"name", "client"}, Default: "name"},
			&cli.Flag{Names: []string{"-n"}, Dest: "n", Kind: cli.Int, Default: "20"}), Run: runTop},
		{Name: "stats", Help: "resolver counters (kresctl metrics)",
			Flags: []*cli.Flag{{Names: []string{"--raw"}, Dest: "raw", Kind: cli.Bool, Help: "print every numeric metric"}}, Run: runStats},
		{Name: "flush", Help: "clear the resolver cache (all, or a name/subtree)",
			Flags: []*cli.Flag{{Names: []string{"--exact"}, Dest: "exact", Kind: cli.Bool, Help: "only that exact name, not its subtree"}},
			Args:  []*cli.Arg{{Name: "name", N: cli.Optional}}, Run: runFlush},
	}}
}

// ---- running tools ----

// run runs a tool; a tool that is missing or times out is an error, a non-zero exit is reported in the result.
func run(c *cli.Ctx, timeout int, argv ...string) (apply.Result, error) {
	r := c.ExecRaw(secs(timeout), apply.Cmd{Argv: argv})
	if r.Err != nil {
		if _, isExit := r.Err.(*cli.ExitError); !isExit {
			return apply.Result{}, r.Err
		}
	}
	return apply.Result{Stdout: r.Stdout, Stderr: r.Stderr, Code: r.Code}, nil
}

func failText(r apply.Result) string {
	if s := strings.TrimSpace(r.Stderr); s != "" {
		return s
	}
	return strings.TrimSpace(r.Stdout)
}

// ---- query log ----

func events(c *cli.Ctx, a *cli.Args) ([]Query, error) {
	n, err := cli.ParseSince(a.Str("since"))
	if err != nil {
		return nil, err
	}
	r, err := run(c, 120, "journalctl", "--no-pager", "-o", "cat", "--namespace="+paths.DNSLogNamespace, "-t", "dmz-dns",
		"--since", cli.JournalSince(n), "-o", "short-iso")
	if err != nil {
		return nil, err
	}
	var out []Query
	for _, l := range strings.Split(r.Stdout, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		q, ok := ParseQuery(l)
		if !ok || (a.Str("client") != "" && q.Client != a.Str("client")) || (a.Str("name") != "" && !NameMatches(q.QName, a.Str("name"))) ||
			(a.Bool("failed") && !q.failed()) {
			continue
		}
		out = append(out, q)
	}
	return out, nil
}

func runHistory(c *cli.Ctx, a *cli.Args) int {
	ev, err := events(c, a)
	if err != nil {
		return c.Fail(err)
	}
	shown := ev
	if n := a.Int("n"); n != 0 && n < len(ev) {
		shown = ev[len(ev)-n:]
	}
	rows := [][]string{{"TIME", "CLIENT", "NAME", "TYPE", "RCODE"}}
	for _, e := range shown {
		rows = append(rows, []string{e.TS, e.Client, e.QName, e.QType, e.RCode})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	word := "queries"
	if len(ev) == 1 {
		word = "query"
	}
	tail := ""
	if len(shown) < len(ev) {
		tail = fmt.Sprintf(" (showing last %d)", len(shown))
	}
	c.Printf("\n%d %s in the last %s%s\n", len(ev), word, a.Str("since"), tail)
	return 0
}

func runTop(c *cli.Ctx, a *cli.Args) int {
	ev, err := events(c, a)
	if err != nil {
		return c.Fail(err)
	}
	by := a.Str("by")
	cnt, bad := map[string]int{}, map[string]int{}
	for _, e := range ev {
		k := e.Client
		if by == "name" {
			k = NormName(e.QName)
		}
		cnt[k]++
		if e.failed() {
			bad[k]++
		}
	}
	keys := make([]string, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if cnt[keys[i]] != cnt[keys[j]] {
			return cnt[keys[i]] > cnt[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if n := a.Int("n"); n >= 0 && n < len(keys) {
		keys = keys[:n]
	}
	rows := [][]string{{strings.ToUpper(by), "QUERIES", "FAILED"}}
	for _, k := range keys {
		failed := ""
		if bad[k] > 0 {
			failed = fmt.Sprint(bad[k])
		}
		rows = append(rows, []string{k, fmt.Sprint(cnt[k]), failed})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	c.Printf("\n%d queries in the last %s\n", len(ev), a.Str("since"))
	return 0
}

// ---- dnsdist console ----

// console runs a Lua command in dnsdist and returns its output.
func console(c *cli.Ctx, lua string) (string, error) {
	r, err := run(c, 20, "dnsdist", "-C", ClientFile, "-c", "-e", lua)
	if err != nil {
		return "", err
	}
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	if r.Code != 0 {
		if out == "" {
			out = "failed"
		}
		return "", cli.Errorf("dnsdist console: %s (is dnsdist running? systemctl status dnsdist)", out)
	}
	return out, nil
}

func reloadData(c *cli.Ctx) (string, error) {
	out, err := console(c, "dmzReload()")
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(out, "reloaded") {
		return "", cli.Errorf("dnsdist kept the previous table: %s", out)
	}
	return out, nil
}

func runReload(c *cli.Ctx, a *cli.Args) int {
	out, err := reloadData(c)
	if err != nil {
		return c.Fail(err)
	}
	c.Println(out)
	return 0
}

// ---- stats, flush ----

// R-DNS-21: dns stats reads dnsdist's counters through the console
func runStats(c *cli.Ctx, a *cli.Args) int {
	var front []Line
	if out, err := console(c, "dumpStats()"); err == nil {
		front = ParseDnsdistStats(out)
	}
	if len(front) > 0 {
		c.Println("dnsdist (the front)")
		w := 0
		for _, l := range front {
			w = max(w, len([]rune(l.Label)))
		}
		for _, l := range front {
			c.Printf("  %s  %s\n", pad(l.Label, w), l.Value)
		}
		c.Println("resolver (Knot)")
	} else {
		c.Println("dnsdist: no answer from its console")
	}
	r, err := run(c, 30, "kresctl", "metrics")
	if err != nil {
		return c.Fail(err)
	}
	if r.Code != 0 {
		return c.Failf("kresctl metrics failed: %s", failText(r))
	}
	flat, jerr := ParseMetrics(r.Stdout)
	if jerr != nil {
		return c.Failf("kresctl metrics did not return JSON")
	}
	if a.Bool("raw") {
		for _, k := range sortedKeys(flat) {
			c.Printf("%s %s\n", k, flat[k])
		}
		return 0
	}
	lines := SummarizeMetrics(flat)
	if len(lines) == 0 {
		c.Println("no recognisable counters; showing all (use --raw to see them unfiltered)")
		for i, k := range sortedKeys(flat) {
			if i >= 40 {
				break
			}
			lines = append(lines, Line{k, flat[k].String()})
		}
	}
	w := 0
	for _, l := range lines {
		w = max(w, len([]rune(l.Label)))
	}
	for _, l := range lines {
		c.Printf("%s  %s\n", pad(l.Label, w), l.Value)
	}
	return 0
}

func pad(s string, w int) string {
	if n := len([]rune(s)); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

func runFlush(c *cli.Ctx, a *cli.Args) int {
	argv := []string{"kresctl", "cache", "clear"}
	name := a.Str("name")
	switch {
	case name != "":
		if a.Bool("exact") {
			argv = append(argv, "--exact-name")
		}
		if !strings.HasSuffix(name, ".") {
			name += "."
		}
		argv = append(argv, name)
	case a.Bool("exact"):
		return c.Failf("--exact needs a name")
	}
	r, err := run(c, 60, argv...)
	if err != nil {
		return c.Fail(err)
	}
	if r.Code != 0 {
		return c.Failf("kresctl cache clear failed: %s", failText(r))
	}
	out := strings.TrimSpace(r.Stdout)
	if out == "" {
		out = "cache cleared"
	}
	if a.Str("name") != "" {
		out += " (" + a.Str("name") + ")"
	}
	c.Println(out)
	return 0
}

// ---- leases ----

// R-DNS-23: dns leases reads Kea's leases and computes the names
func runLeases(c *cli.Ctx, a *cli.Args) int {
	if !a.Bool("sync") { // R-DNSN-7: the daemon's table is the truth when it runs; the stage-1 reader below is the fallback and the --sync path
		if resp, err := dnsnames.Call(c.RP(paths.DNSNamesSocket), dnsnames.Request{Cmd: "leases"}, 5*time.Second); err == nil {
			if len(resp.Rows) == 0 {
				c.Println("no lease names")
				return 0
			}
			rows := [][]string{{"NAME", "ADDRESS", "ZONE", "SOURCE", "EXPIRES"}}
			for _, r := range resp.Rows {
				rows = append(rows, []string{strings.TrimRight(r.Name, "."), r.Address, r.Zone, r.Source, c.Now().Sub(time.Unix(r.Expires, 0)).Round(time.Second).String()})
			}
			fmt.Fprint(c.Stdout, cli.Table(rows))
			return 0
		}
	}
	m, err := loadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	leases, err := (&kea.Client{Path: c.RP(paths.KeaSocket), Dial: kea.Dial}).Leases()
	if err != nil {
		return c.Fail(err)
	}
	now := float64(c.Now().UnixNano()) / 1e9
	names, skipped := LeaseNames(m, leases, now)
	if len(names) > 0 {
		rows := [][]string{{"NAME", "ADDRESS", "ZONE"}}
		for _, n := range names {
			rows = append(rows, []string{strings.TrimRight(n.Name, "."), n.IP, n.Zone})
		}
		fmt.Fprint(c.Stdout, cli.Table(rows))
	} else {
		c.Println("no lease names (a zone needs dns.register_leases: true and a domain, and a client must send a hostname)")
	}
	for _, s := range skipped {
		c.Printf("skipped %s (%s): %s\n", cli.Safe(s.Host), s.IP, s.Why)
	}
	if a.Bool("sync") {
		// Q-DNS-6: with the names daemon running, dnsdist takes the names by push and reads no names file; --sync then asks the daemon to reconcile with Kea and push
		sock := c.RP(paths.DNSNamesSocket)
		if _, err := dnsnames.Call(sock, dnsnames.Request{Cmd: "reconcile", Reason: "operator"}, 10*time.Second); err == nil {
			if _, err := dnsnames.Call(sock, dnsnames.Request{Cmd: "reload"}, 10*time.Second); err != nil {
				return c.Fail(err)
			}
			c.Println("reloaded: the lease-names daemon reconciled with Kea and pushed the names to dnsdist")
			return 0
		}
		if err := atomicWrite(LeasesFile, LeaseFile(names), 0o644); err != nil {
			return c.Failf("cannot write %s: %s (run as root)", LeasesFile, errText(err))
		}
		out, err := reloadData(c)
		if err != nil {
			return c.Fail(err)
		}
		c.Println(out)
	}
	return 0
}

func loadModel(c *cli.Ctx, a *cli.Args) (*model.Model, error) {
	path := c.ConfigPath(a)
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	if errs := validate.Validate(cfg); len(errs) > 0 {
		return nil, cli.Errorf("%s is invalid:\n  - %s", path, strings.Join(errs, "\n  - "))
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		return nil, cli.Errorf("%v", err)
	}
	return m, nil
}

// ---- files ----

func errText(err error) string {
	if pe, ok := err.(*fs.PathError); ok {
		err = pe.Err
	}
	s := err.Error()
	if s != "" {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

// atomicWrite writes a temporary file in the same directory, sets the mode and renames it over path.
func atomicWrite(path, data string, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".dmz-")
	if err != nil {
		return err
	}
	name := f.Name()
	_, werr := f.WriteString(data)
	cerr := f.Close()
	var merr error
	if werr == nil && cerr == nil {
		merr = os.Chmod(name, mode)
	}
	for _, e := range []error{werr, cerr, merr} {
		if e != nil {
			os.Remove(name)
			return e
		}
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

func secs(n int) time.Duration { return time.Duration(n) * time.Second }

// ---- the lease-names daemon (R-DNSN-4, R-DNSN-5) ----

func runStatus(c *cli.Ctx, a *cli.Args) int {
	resp, err := dnsnames.Call(c.RP(paths.DNSNamesSocket), dnsnames.Request{Cmd: "status"}, 5*time.Second)
	if err != nil {
		return c.Fail(err)
	}
	st := resp.Status
	c.Printf("node             %s\n", st.Node)
	c.Printf("table hash       %s\n", st.TableHash)
	c.Printf("names            %d (ledger: %d records, %d active, %d superseded)\n", st.Names, st.Records, st.Active, st.Superseded)
	kea := "down"
	if st.KeaUp {
		kea = "up"
	}
	last := "never"
	if st.LastReconcile > 0 {
		last = fmt.Sprintf("%s ago (%s)", c.Now().Sub(time.Unix(st.LastReconcile, 0)).Round(time.Second), st.LastReason)
	}
	c.Printf("kea              %s, %d reconciles, last %s, %d empty replies held\n", kea, st.Reconciles, last, st.EmptyHeld)
	c.Printf("dnsdist reloads  %d ok, %d failed%s\n", st.Reloads, st.ReloadFailures, map[bool]string{true: ", one pending", false: ""}[st.ReloadPending])
	if st.LedgerRecovered > 0 {
		c.Printf("ledger           %d unreadable lines were skipped on the last start\n", st.LedgerRecovered)
	}
	return 0
}

func runReconcile(c *cli.Ctx, a *cli.Args) int {
	if _, err := dnsnames.Call(c.RP(paths.DNSNamesSocket), dnsnames.Request{Cmd: "reconcile", Reason: "operator"}, 30*time.Second); err != nil {
		return c.Fail(err)
	}
	c.Println("reconciled with Kea")
	return 0
}
