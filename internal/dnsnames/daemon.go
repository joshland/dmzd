// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"math/rand"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// RunOptions of `dmzd dns-names`.
type RunOptions struct {
	Table     string // leased.json
	Ledger    string
	Lua       string
	Socket    string
	Client    string // dnsdist console client file
	APISocket string // the dmzd API's unix socket (the peer forward goes through it)
	KeaLeases string // Kea's lease file (memfile): watched for changes the hook does not report (Q-DNS-6); empty: not watched
	HAFile    string // the keepalived notify script's state file, watched for a VRRP transition
	Logf      func(format string, args ...any)
	Root      string // DMZ_ROOT, read by the entry point (A-7)
}

// DefaultRunOptions are the paths of the packaged system below root ("" for the real root).
func DefaultRunOptions(root string) RunOptions {
	return RunOptions{Root: root, Table: paths.RP(root, paths.LeasedJSON), Ledger: paths.RP(root, paths.DNSNamesLedger), Lua: paths.RP(root, paths.DNSLeasesFile),
		Socket: paths.RP(root, paths.DNSNamesSocket), Client: paths.RP(root, paths.DNSClientFile), APISocket: paths.RP(root, "/run/dmz/dmzd.sock"), KeaLeases: paths.RP(root, paths.KeaLeasesCSV), HAFile: paths.RP(root, paths.HAStateFile)}
}

// reloadTable re-reads leased.json when its bytes differ from the last read and gives the engine the new table; a bad file keeps the old one.
func reloadTable(path string, last []byte, e *Engine, logf func(string, ...any)) []byte {
	b, err := os.ReadFile(path)
	if err != nil || string(b) == string(last) {
		return last
	}
	t, err := leasezones.Parse(b)
	if err != nil {
		logf("leased.json not reloaded, the old table stays: %v", err)
		return last
	}
	e.SetTable(t)
	logf("leased.json changed: the zone table was reloaded")
	return b
}

func loadTable(path string) (*leasezones.Table, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return leasezones.Parse(b)
}

// Run is the daemon: the engine, the socket, a 500 ms tick, SIGHUP (re-read leased.json), SIGUSR2 (reconcile), and a poll of the VRRP state file.
// It returns when ctx is done.
func Run(ctx context.Context, o RunOptions) error {
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// The handler comes first: `systemctl reload` right after the start sends SIGHUP, and before Notify that kills the daemon (rig run 140).
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR2)
	defer signal.Stop(sig)
	zt, err := loadTable(o.Table)
	if err != nil {
		return err
	}
	tableRaw, _ := os.ReadFile(o.Table)
	led, err := OpenLedger(o.Ledger)
	if err != nil {
		return err
	}
	defer led.Close() // the last window's appends are fsynced on the way out
	if led.Recovered > 0 {
		logf("ledger: skipped %d unreadable lines on open", led.Recovered)
	}
	node := zt.Node
	if node == "" {
		node = SourceFwA
	}
	e := New(Config{Node: node, LuaFile: o.Lua, Live: true, Logf: logf,
		Jitter: func(max time.Duration) time.Duration { return time.Duration(rand.Int63n(int64(max) + 1)) }},
		realClock{}, NewKeaSocket(o.Root), &DnsdistReloader{Client: o.Client}, led, zt)
	if err := os.MkdirAll(paths.RP(o.Root, paths.RunDir), 0o755); err != nil {
		return err
	}
	gid := -1
	for _, name := range []string{"kea", "_kea"} { // Kea's group: kea on Arch and Fedora, _kea on Debian (R-APPLY-3)
		if g, err := user.LookupGroup(name); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
			break
		}
	}
	ln, err := Listen(o.Socket, gid, 0o660)
	if err != nil {
		return err
	}
	defer ln.Close()
	go Serve(ctx, ln, e)
	fw := &Forwarder{Socket: o.APISocket, Enabled: e.PeerOn, Logf: logf} // Q-DNS-6: this node's hook events go to the HA peer, if one is configured
	e.SetForward(fw.Add)
	go fw.Run(ctx)
	_ = e.Reconcile(ctx, "start") // an unreachable Kea is retried by the safety net and the count check
	logf("dns-names started: node=%s, %d records, table %s", node, led.Len(), e.Status().TableHash)

	// Event-driven loop (Q-DNS-6): no ticker. A timer is armed for the earliest due time (a debounced rebuild, a retry, the confirming read, the drift check,
	// the safety net) and re-armed when something moves it earlier; the files that matter are watched with inotify (leased.json, the keepalived state file,
	// Kea's lease file) instead of being polled.
	changed := make(chan string, 16)
	watched := []string{o.Table, o.HAFile}
	if o.KeaLeases != "" {
		watched = append(watched, o.KeaLeases)
	}
	go func() {
		err := Watch(ctx, watched, func(p string) {
			select {
			case changed <- p:
			default: // a full channel means plenty is pending; each handler re-reads the file anyway
			}
		})
		if err != nil {
			logf("file watch not running (%v): the drift check (10 s) and the safety net (15 min) run instead", err)
			e.EnablePolling()
		}
	}()
	lastHA, _ := os.ReadFile(o.HAFile)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var tc <-chan time.Time
		if d := e.NextDue(); !d.IsZero() {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			wait := time.Until(d)
			if wait < 0 {
				wait = 0
			}
			timer.Reset(wait)
			tc = timer.C
		}
		select {
		case <-ctx.Done():
			return nil
		case s := <-sig:
			if s == syscall.SIGHUP {
				tableRaw = reloadTable(o.Table, tableRaw, e, logf)
			} else {
				_ = e.Reconcile(ctx, "signal")
			}
		case <-tc:
			if err := e.Tick(ctx); err != nil {
				logf("tick: %v", err)
			}
		case <-e.Woken():
		case p := <-changed:
			if p == "" || p == o.Table { // leased.json written after the start or a lost SIGHUP: the zones must not stay stale
				tableRaw = reloadTable(o.Table, tableRaw, e, logf)
			}
			if p == "" || p == o.HAFile { // R-DNSN-4: a VRRP master transition forces a full reconcile
				if cur, _ := os.ReadFile(o.HAFile); string(cur) != string(lastHA) {
					lastHA = cur
					_ = e.Reconcile(ctx, "vrrp")
				}
			}
			if p == "" || (o.KeaLeases != "" && p == o.KeaLeases) { // a lease this node only received (HA replication) or one that went: one cheap count check
				e.ScheduleCountCheck()
			}
		}
	}
}
