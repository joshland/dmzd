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
	Table  string // leased.json
	Ledger string
	Lua    string
	Socket string
	Client string // dnsdist console client file
	HAFile string // the keepalived notify script's state file, polled for a VRRP transition
	Logf   func(format string, args ...any)
}

// DefaultRunOptions are the paths of the packaged system.
func DefaultRunOptions() RunOptions {
	return RunOptions{Table: paths.RP(paths.LeasedJSON), Ledger: paths.RP(paths.DNSNamesLedger), Lua: paths.RP(paths.DNSLeasesFile),
		Socket: paths.RP(paths.DNSNamesSocket), Client: paths.RP(paths.DNSClientFile), HAFile: paths.RP(paths.HAStateFile)}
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
	zt, err := loadTable(o.Table)
	if err != nil {
		return err
	}
	led, err := OpenLedger(o.Ledger)
	if err != nil {
		return err
	}
	if led.Recovered > 0 {
		logf("ledger: skipped %d unreadable lines on open", led.Recovered)
	}
	node := zt.Node
	if node == "" {
		node = SourceFwA
	}
	e := New(Config{Node: node, LuaFile: o.Lua, Logf: logf,
		Jitter: func(max time.Duration) time.Duration { return time.Duration(rand.Int63n(int64(max) + 1)) }},
		realClock{}, NewKeaSocket(), &DnsdistReloader{Client: o.Client}, led, zt)
	if err := os.MkdirAll(paths.RP(paths.RunDir), 0o755); err != nil {
		return err
	}
	gid := -1
	if g, err := user.LookupGroup("kea"); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	ln, err := Listen(o.Socket, gid, 0o660)
	if err != nil {
		return err
	}
	defer ln.Close()
	go Serve(ctx, ln, e)
	_ = e.Reconcile(ctx, "start") // an unreachable Kea is retried by the safety net and the count check
	logf("dns-names started: node=%s, %d records, table %s", node, led.Len(), e.Status().TableHash)

	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR2)
	defer signal.Stop(sig)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	lastHA, _ := os.ReadFile(o.HAFile)
	haPoll := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case s := <-sig:
			if s == syscall.SIGHUP {
				if t, err := loadTable(o.Table); err != nil {
					logf("leased.json not reloaded, the old table stays: %v", err)
				} else {
					e.SetTable(t)
				}
			} else {
				_ = e.Reconcile(ctx, "signal")
			}
		case <-tick.C:
			if err := e.Tick(ctx); err != nil {
				logf("tick: %v", err)
			}
			if time.Since(haPoll) >= 2*time.Second { // R-DNSN-4: a VRRP master transition forces a full reconcile
				haPoll = time.Now()
				if cur, _ := os.ReadFile(o.HAFile); string(cur) != string(lastHA) {
					lastHA = cur
					_ = e.Reconcile(ctx, "vrrp")
				}
			}
		}
	}
}
