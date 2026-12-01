// SPDX-License-Identifier: GPL-2.0-only

// Package conn holds the `dmzctl conn` commands (R-CLI-21) and the conntrack helpers `status` and `monitor` share.
package conn

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

func init() { cli.Register(Spec()) }

// RunTool runs a tool (R-CLI-5). Only a missing binary or a timeout is an error; a non-zero exit is the caller's to judge.
func RunTool(c *cli.Ctx, timeout time.Duration, argv ...string) (cli.Result, error) {
	r := c.ExecRaw(timeout, apply.Cmd{Argv: argv})
	var ee *cli.ExitError
	if r.Err != nil && !errors.As(r.Err, &ee) {
		return r, r.Err
	}
	return r, nil
}

// ReadInt reads an integer file below $DMZ_ROOT (R-CLI-14).
func ReadInt(c *cli.Ctx, path string) (int, bool) {
	b, err := os.ReadFile(c.RP(path))
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return n, err == nil
}

// Usage is the conntrack table fill from /proc (R-CLI-14): the count (have = false when unreadable) and the maximum (0 when unreadable).
func Usage(c *cli.Ctx) (count, max int, have bool) {
	count, have = ReadInt(c, "/proc/sys/net/netfilter/nf_conntrack_count")
	max, _ = ReadInt(c, "/proc/sys/net/netfilter/nf_conntrack_max")
	return
}

// UsageText is `<count>[ / <max> (<pct>%)]`.
func UsageText(count, max int) string {
	s := strconv.Itoa(count)
	if max != 0 {
		s += fmt.Sprintf(" / %d (%.1f%%)", max, 100*float64(count)/float64(max))
	}
	return s
}

// ---- filters (R-CLI-21)

type filter struct {
	src, dst, proto, state string
	port                   *int
}

func filterOf(a *cli.Args, withState bool) filter {
	f := filter{src: a.Str("src"), dst: a.Str("dst"), proto: a.Str("proto")}
	if withState {
		f.state = a.Str("state")
	}
	if a.Has("port") {
		p := a.Int("port")
		f.port = &p
	}
	return f
}

func (f filter) match(e *Entry) bool {
	if f.src != "" && e.Src != f.src {
		return false
	}
	if f.dst != "" && e.Dst != f.dst {
		return false
	}
	if f.port != nil && !eq(e.Sport, *f.port) && !eq(e.Dport, *f.port) {
		return false
	}
	if f.proto != "" && e.Proto != f.proto {
		return false
	}
	if f.state != "" && !strings.EqualFold(e.State, f.state) {
		return false
	}
	return true
}

func eq(p *int, v int) bool { return p != nil && *p == v }

func (f filter) check() error {
	for _, v := range []string{f.src, f.dst} {
		if v != "" {
			if _, err := netip.ParseAddr(v); err != nil {
				return cli.Errorf("bad IP address '%s'", v)
			}
		}
	}
	return nil
}

func entries(c *cli.Ctx, f filter) ([]*Entry, error) {
	r, err := RunTool(c, 60*time.Second, "conntrack", "-L")
	if err != nil {
		return nil, err
	}
	if r.Code != 0 {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = "need root?"
		}
		return nil, cli.Errorf("conntrack -L failed: %s", msg)
	}
	var out []*Entry
	for _, e := range ParseConntrackOutput(r.Stdout) {
		if f.match(e) {
			out = append(out, e)
		}
	}
	return out, nil
}

func ep(ip string, port *int) string {
	if port != nil {
		return ip + ":" + strconv.Itoa(*port)
	}
	return ip
}

func itoa(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

func orZero(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// headN is Python's xs[:n]: n > 0 the first n, 0 all (callers pass 0 for "all"), n < 0 all but the last -n.
func headN[T any](xs []T, n int) []T {
	if n == 0 {
		return xs
	}
	if n > 0 {
		if n > len(xs) {
			n = len(xs)
		}
		return xs[:n]
	}
	if -n >= len(xs) {
		return nil
	}
	return xs[:len(xs)+n]
}

// tailN is Python's xs[-n:] for n != 0 (all for 0): the last n; n < 0 drops the first -n.
func tailN[T any](xs []T, n int) []T {
	if n == 0 {
		return xs
	}
	if n > 0 {
		if n > len(xs) {
			n = len(xs)
		}
		return xs[len(xs)-n:]
	}
	if -n >= len(xs) {
		return nil
	}
	return xs[-n:]
}

// ---- commands

func cmdList(c *cli.Ctx, a *cli.Args) int {
	f := filterOf(a, true)
	if err := f.check(); err != nil {
		return c.Fail(err)
	}
	ents, err := entries(c, f)
	if err != nil {
		return c.Fail(err)
	}
	haveAcct, haveAge := false, false
	for _, e := range ents {
		haveAcct = haveAcct || e.OBytes != nil
		haveAge = haveAge || e.Age != nil
	}
	hdr := []string{"PROTO", "STATE"}
	if haveAge {
		hdr = append(hdr, "AGE")
	}
	hdr = append(hdr, "TTL", "ORIGINAL", "REPLY")
	if haveAcct {
		hdr = append(hdr, "BYTES(o/r)")
	}
	rows := [][]string{hdr}
	for _, e := range headN(ents, a.Int("limit")) {
		st := e.State
		if st == "" && e.Proto != "icmp" {
			st = "-"
		}
		if hasFlag(e, "UNREPLIED") {
			if st != "" && st != "-" {
				st += " "
			} else {
				st = ""
			}
			st += "UNREPLIED"
		}
		row := []string{e.Proto, st}
		if haveAge {
			age := ""
			if e.Age != nil {
				age = cli.HumanAge(int64(*e.Age))
			}
			row = append(row, age)
		}
		row = append(row, itoa(e.TTL), ep(e.Src, e.Sport)+" -> "+ep(e.Dst, e.Dport), ep(e.RSrc, e.RSport)+" -> "+ep(e.RDst, e.RDport))
		if haveAcct {
			row = append(row, cli.HumanBytes(int64(orZero(e.OBytes)))+"/"+cli.HumanBytes(int64(orZero(e.RBytes))))
		}
		rows = append(rows, row)
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	shown := len(rows) - 1
	extra := ""
	if shown < len(ents) {
		extra = fmt.Sprintf(" (showing %d)", shown)
	}
	c.Printf("\n%d connection(s)%s\n", len(ents), extra)
	return 0
}

func hasFlag(e *Entry, f string) bool {
	for _, x := range e.Flags {
		if x == f {
			return true
		}
	}
	return false
}

func cmdTop(c *cli.Ctx, a *cli.Args) int {
	f := filterOf(a, true)
	ents, err := entries(c, f)
	if err != nil {
		return c.Fail(err)
	}
	by := a.Str("by")
	key := func(e *Entry) string {
		switch by {
		case "dst":
			return e.Dst
		case "port":
			if e.Dport != nil {
				return e.Proto + "/" + strconv.Itoa(*e.Dport)
			}
			return e.Proto
		}
		return e.Src
	}
	cnt, byt := map[string]int{}, map[string]int{}
	haveAcct := false
	for _, e := range ents {
		k := key(e)
		cnt[k]++
		byt[k] += orZero(e.OBytes) + orZero(e.RBytes)
		haveAcct = haveAcct || e.OBytes != nil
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
	hdr := []string{strings.ToUpper(by), "CONNECTIONS"}
	if haveAcct {
		hdr = append(hdr, "BYTES")
	}
	rows := [][]string{hdr}
	topN := a.Int("n")
	if topN == 0 { // Python's keys[:0]
		keys = nil
	}
	for _, k := range headN(keys, topN) {
		r := []string{k, strconv.Itoa(cnt[k])}
		if haveAcct {
			r = append(r, cli.HumanBytes(int64(byt[k])))
		}
		rows = append(rows, r)
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	return 0
}

// FormatEvent is one line of `conn watch`.
func FormatEvent(e *Entry) string {
	ev := e.Event
	if ev == "" {
		ev = "?"
	}
	tail := e.State
	if hasFlag(e, "UNREPLIED") {
		tail = strings.TrimSpace(tail + " UNREPLIED")
	}
	return strings.TrimRight(fmt.Sprintf("%-8s %-5s %s -> %s  %s", ev, e.Proto, ep(e.Src, e.Sport), ep(e.Dst, e.Dport), tail), " \t\n\r\v\f")
}

var errInterrupted = errors.New("interrupted")

// Stream runs a long-lived command and calls fn per stdout line until it ends or the user interrupts (errInterrupted). Tests replace it.
var Stream = func(c *cli.Ctx, argv []string, fn func(line string)) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return cli.Errorf("%s: command not found (is conntrack-tools installed?)", argv[0])
		}
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	interrupted := make(chan struct{})
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-sig:
			close(interrupted)
			_ = cmd.Process.Kill()
		case <-done:
		}
	}()
	r := bufio.NewReader(out)
	for {
		line, err := r.ReadString('\n')
		if line != "" {
			fn(line)
		}
		if err != nil {
			break
		}
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	select {
	case <-interrupted:
		return errInterrupted
	default:
	}
	return nil
}

func cmdWatch(c *cli.Ctx, a *cli.Args) int {
	f := filterOf(a, true)
	if err := f.check(); err != nil {
		return c.Fail(err)
	}
	err := Stream(c, []string{"conntrack", "-E", "-o", "timestamp"}, func(line string) {
		if e := ParseConntrack(line); e != nil && f.match(e) {
			fmt.Fprintln(c.Stdout, FormatEvent(e))
			if fl, ok := c.Stdout.(interface{ Flush() error }); ok {
				_ = fl.Flush()
			}
		}
	})
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errInterrupted):
		fmt.Fprintln(c.Stdout)
		return 0
	}
	return c.Fail(err)
}

func cmdStats(c *cli.Ctx, a *cli.Args) int {
	count, max, have := Usage(c)
	if !have {
		r, err := RunTool(c, 0, "conntrack", "-C")
		if err != nil {
			return c.Fail(err)
		}
		if s := strings.TrimSpace(r.Stdout); r.Code == 0 && isDigits(s) {
			count, _ = strconv.Atoi(s)
			have = true
		}
	}
	switch {
	case have && max != 0:
		c.Printf("table      %d / %d (%.1f%% full)\n", count, max, 100*float64(count)/float64(max))
	case have:
		c.Printf("table      %d entries\n", count)
	default:
		c.Println("table      unknown (conntrack module not loaded?)")
	}
	r, err := RunTool(c, 0, "conntrack", "-S")
	if err != nil {
		return c.Fail(err)
	}
	if r.Code != 0 {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = "need root?"
		}
		return c.Failf("conntrack -S failed: %s", msg)
	}
	st := ParseStats(r.Stdout)
	for _, k := range []string{"found", "invalid", "insert", "insert_failed", "drop", "early_drop", "error", "search_restart"} {
		v, ok := st[k]
		if !ok {
			continue
		}
		warn := ""
		if (k == "insert_failed" || k == "drop" || k == "early_drop") && v != 0 {
			warn = "   <-- table full or clashing"
		}
		c.Printf("%-14s %d%s\n", k, v, warn)
	}
	return 0
}

func cmdKill(c *cli.Ctx, a *cli.Args) int {
	f := filterOf(a, false)
	if err := f.check(); err != nil {
		return c.Fail(err)
	}
	argv := []string{"conntrack", "-D"}
	n := 0
	if f.src != "" {
		argv = append(argv, "-s", f.src)
		n++
	}
	if f.dst != "" {
		argv = append(argv, "-d", f.dst)
		n++
	}
	if f.proto != "" {
		argv = append(argv, "-p", f.proto)
		n++
	}
	if f.port != nil {
		argv = append(argv, "--dport", strconv.Itoa(*f.port))
		if f.proto == "" {
			return c.Failf("--port needs --proto (conntrack requires a protocol)")
		}
		n++
	}
	if n == 0 {
		return c.Failf("refusing to delete everything: give at least one of --src --dst --proto --port")
	}
	r, err := RunTool(c, 0, argv...)
	if err != nil {
		return c.Fail(err)
	}
	msg := r.Stderr
	if msg == "" {
		msg = r.Stdout
	}
	msg = strings.TrimSpace(msg)
	if r.Code != 0 && !strings.Contains(msg, "0 flow entries") {
		if msg == "" {
			msg = "no matching entries"
		}
		return c.Failf("conntrack -D failed: %s", msg)
	}
	if msg == "" {
		msg = "done"
	}
	c.Println(msg)
	return 0
}

func cmdDrops(c *cli.Ctx, a *cli.Args) int {
	f := filter{src: a.Str("src")}
	if a.Has("port") {
		p := a.Int("port")
		f.port = &p
	}
	if err := f.check(); err != nil {
		return c.Fail(err)
	}
	since := a.Str("since")
	secs, err := cli.ParseSince(strings.TrimSpace(since))
	if err != nil {
		return c.Failf("bad duration '%s' (use e.g. 90s, 15m, 1h, 2d)", since)
	}
	r, err := RunTool(c, 60*time.Second, "journalctl", "--no-pager", "-o", "cat", "-k", "--since", cli.JournalSince(secs), "-o", "short-iso")
	if err != nil {
		return c.Fail(err)
	}
	var ev []*Drop
	for _, l := range strings.Split(r.Stdout, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		d := ParseDrop(l)
		if d == nil {
			continue
		}
		if f.src != "" && d.Get("SRC") != f.src {
			continue
		}
		if f.port != nil {
			s, sok := d.Int("SPT")
			p, pok := d.Int("DPT")
			if !(sok && s == *f.port) && !(pok && p == *f.port) {
				continue
			}
		}
		ev = append(ev, d)
	}
	shown := tailN(ev, a.Int("n"))
	rows := [][]string{{"TIME", "IN", "OUT", "PROTO", "SRC", "SPORT", "DST", "DPORT", "FLAGS"}}
	for _, d := range shown {
		out := d.Get("OUT")
		if out == "" {
			out = "-"
		}
		rows = append(rows, []string{d.TS, d.Get("IN"), out, d.Get("PROTO"), d.Get("SRC"), d.Get("SPT"), d.Get("DST"), d.Get("DPT"), strings.Join(d.Flags, " ")})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	cnt := map[string]int{}
	var order []string
	for _, d := range ev {
		s := d.Get("SRC")
		if _, ok := cnt[s]; !ok {
			order = append(order, s)
		}
		cnt[s]++
	}
	sort.SliceStable(order, func(i, j int) bool { return cnt[order[i]] > cnt[order[j]] }) // Counter.most_common: stable, first seen first
	line := fmt.Sprintf("\n%d drop(s) in the last %s", len(ev), since)
	if len(shown) < len(ev) {
		line += fmt.Sprintf(" (showing last %d)", len(shown))
	}
	c.Println(line + "  [rate-limited log copy; counts are a lower bound]")
	if len(order) > 0 {
		var parts []string
		for _, s := range headN(order, 5) {
			parts = append(parts, fmt.Sprintf("%s (%d)", s, cnt[s]))
		}
		c.Println("top sources: " + strings.Join(parts, ", "))
	}
	return 0
}

func filterFlags(state bool) []*cli.Flag {
	fl := []*cli.Flag{
		{Names: []string{"--src"}, Dest: "src", Kind: cli.String, Help: "original source IP"},
		{Names: []string{"--dst"}, Dest: "dst", Kind: cli.String, Help: "original destination IP"},
		{Names: []string{"--port"}, Dest: "port", Kind: cli.Int, Help: "source or destination port"},
		{Names: []string{"--proto"}, Dest: "proto", Kind: cli.String, Help: "tcp, udp, icmp ..."},
	}
	if state {
		fl = append(fl, &cli.Flag{Names: []string{"--state"}, Dest: "state", Kind: cli.String, Help: "e.g. ESTABLISHED, SYN_SENT, TIME_WAIT"})
	}
	return fl
}

// Spec is the `conn` command group.
func Spec() *cli.Spec {
	kill := filterFlags(false)
	kill[2].Help = "destination port (needs --proto)"
	return &cli.Spec{Name: "conn", Root: cli.RootYes, Help: "connection tracking: list, top, watch, stats, kill, drops, nat-heal", Subs: []*cli.Spec{
		{Name: "list", Help: "current conntrack entries", Run: cmdList, Flags: append(filterFlags(true),
			&cli.Flag{Names: []string{"--limit"}, Dest: "limit", Kind: cli.Int, Default: "200", Help: "max rows (0 = all), default 200"})},
		{Name: "top", Help: "busiest talkers", Run: cmdTop, Flags: append([]*cli.Flag{
			{Names: []string{"--by"}, Dest: "by", Kind: cli.String, Default: "src", Choices: []string{"src", "dst", "port"}},
			{Names: []string{"-n"}, Dest: "n", Kind: cli.Int, Default: "10"}}, filterFlags(true)...)},
		{Name: "watch", Help: "live NEW/UPDATE/DESTROY events (ctrl-c to stop)", Run: cmdWatch, Flags: filterFlags(true)},
		{Name: "stats", Help: "table fill and conntrack counters", Run: cmdStats},
		{Name: "kill", Help: "delete matching entries (--port is the destination port)", Run: cmdKill, Flags: kill},
		{Name: "nat-heal", Help: "delete the entries that leave the WAN with a LAN source and no NAT (R-NAT-9)", Run: cmdNatHeal, Flags: []*cli.Flag{
			{Names: []string{"--check"}, Dest: "check", Kind: cli.Bool, Help: "list them, delete nothing"},
			{Names: []string{"--why"}, Dest: "why", Kind: cli.String, Help: "the event that runs it, for the journal line"}}},
		{Name: "drops", Help: "recent denied connections (dmz-drop log, rate-limited)", Run: cmdDrops, Flags: []*cli.Flag{
			{Names: []string{"--since"}, Dest: "since", Kind: cli.String, Default: "1h", Help: "e.g. 15m, 1h, 2d (default 1h)"},
			{Names: []string{"-n"}, Dest: "n", Kind: cli.Int, Default: "50", Help: "rows to show (0 = all), default 50"},
			{Names: []string{"--src"}, Dest: "src", Kind: cli.String},
			{Names: []string{"--port"}, Dest: "port", Kind: cli.Int}}},
	}}
}
