// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"context"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
)

// Options are the daemon's seams; the zero value is the real daemon.
type Options struct {
	Clock   ha.Clock
	Signals <-chan os.Signal // SIGHUP reloads, SIGTERM stops
	Stderr  io.Writer
	Exec    ExecFunc                                // ping and conntrackd
	Listen  func(addr string) (net.Listener, error) // the sync server's listener, default tcp
	Notify  func(msg string)                        // sd_notify, default NOTIFY_SOCKET
	Started func(g *ha.Guard)                       // called once the guard is built (tests)
	Root    string                                  // DMZ_ROOT, read by Main (A-7)
	Config  string                                  // DMZ_CONFIG, read by Main
	KeaGate ha.KeaGate                              // the Kea takeover gate (R-HA-33), nil: off; Main builds it from KeaGateEnv
	LLOpen  OpenFunc                                // the link-local transport per interface (Q-HA-9), default the real sockets
}

// Main runs the real daemon: signals are installed first, so a reload never kills a starting guard (11.3).
func Main() int {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGHUP, syscall.SIGTERM)
	o := Options{Signals: ch, Root: os.Getenv("DMZ_ROOT"), Config: os.Getenv("DMZ_CONFIG")}
	gate, err := GateFromEnv(os.Getenv(KeaGateEnv), o.Root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dmz-ha-guard: the Kea gate stays off: %v\n", err)
	}
	o.KeaGate = gate
	return Run(o)
}

// SdNotify sends msg to $NOTIFY_SOCKET (a leading @ is an abstract socket); failures are ignored.
func SdNotify(msg string) {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return
	}
	if addr[0] == '@' {
		addr = "\x00" + addr[1:]
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(msg))
}

// Run is dmz-ha-guard: the exit status.
func Run(o Options) int {
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.Clock == nil {
		o.Clock = ha.RealClock{}
	}
	if o.Listen == nil {
		o.Listen = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	}
	if o.Notify == nil {
		o.Notify = SdNotify
	}
	die := func(f string, a ...any) int {
		fmt.Fprintf(o.Stderr, "dmz-ha-guard: "+f+"\n", a...)
		return 1
	}
	m, err := LoadConfig(o.Root, o.Config)
	if err != nil {
		return die("%v", err)
	}
	if m.SplitLive() { // R-SPLIT-11: a split node runs the elector and nothing else of the guard
		if m.Ha.SyncKeyFile == "" {
			return die("split-ha needs ha.sync_key_file: the elector signs every frame with it (R-ELECT-21)")
		}
		key, err := LoadKey(o.Root, m.Ha.SyncKeyFile)
		if err != nil {
			return die("%v", err)
		}
		return runSplit(o, m, key)
	}
	cfg, keyFile, err := BuildConfig(m)
	if err != nil {
		return die("%v", err)
	}
	key, err := LoadKey(o.Root, keyFile)
	if err != nil {
		return die("%v", err)
	}

	sys := NewSystem(net.JoinHostPort(cfg.HAPeer, strconv.Itoa(cfg.SyncPort)), o.Stderr)
	sys.Root = o.Root
	if o.Exec != nil {
		sys.Exec = o.Exec
	}
	g := ha.NewGuard(cfg, key, o.Clock, sys)
	if o.KeaGate != nil { // Q-HA-14 (a), R-SW-43: the guard holds the standby's Kea out of partner-down while it hears the peer natively (cfg decides when: HasDHCP, KeaNative)
		g.KeaGate = o.KeaGate
	}
	if o.Started != nil {
		o.Started(g)
	}
	// Q-HA-9: paths only in linklocal mode (none in v4: the status stays byte-identical); a SIGHUP can add or remove them.
	llCtx, llStop := context.WithCancel(context.Background())
	defer llStop()
	llp := StartLL(llCtx, o.Root, m, key, o.Clock, o.LLOpen, sys.Log)
	g.LLProbe = llp.Probe
	var hook *LeaseHook
	if wl := m.Ha.WitnessLease; wl != nil { // contract ha-lease 9: only a pair with ha.witness_lease has a lease hook; without one the guard is exactly what it was
		if wkey, err := LoadKey(o.Root, wl.KeyFile); err != nil {
			sys.Log("witness: not used, " + err.Error() + " (the pair runs without the lease until the key is in place; dmzctl bootstrap makes it)")
		} else {
			hook = NewLeaseHook(wl, strconv.FormatInt(m.Ha.Vrid, 10), m.Ha.Role, wkey, sys.Log)
			g.LeaseProbe = hook.Probe
			hook.Bye = func() bool { // the knell on every path: the link-local frames (R-HA-42) and the sync channel
				n := llp.SendBye("active", hook.Epoch(), "stop")
				return g.SendBye() || n > 0
			}
			go hook.Run(llCtx)
			go hook.Notices(llCtx, witness.DefaultPort)
		}
	}

	// R-HA-58 (Q-HA-55 C): every file a VRRP transition runs stays in memory while the guard runs
	pinner := NewPinner(o.Root, PinExtra(o.Root, o.Config), sys.Log)
	repin := make(chan struct{}, 1)
	pinStop := make(chan struct{})
	pinDone := make(chan struct{})
	go func() { defer close(pinDone); pinner.Loop(pinStop, repin) }()
	defer func() { close(pinStop); <-pinDone }()

	// R-LOG-12 (Q-HA-57 B): the failover's journal lines wait in /run; they are moved to the disk every minute, in a goroutine of their own so
	// that a hung disk stalls only the move. It is not waited for at the guard's stop: a move stuck on the disk must not hold the stop.
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-pinStop:
				return
			case now := <-t.C:
				journal.Drain(o.Root, now)
			}
		}
	}()

	var mu sync.Mutex // the current address and the running sync server
	var srv *syncServer
	addr := net.JoinHostPort(cfg.HAAddr, strconv.Itoa(cfg.SyncPort))
	var ctl *controlServer
	stop := make(chan struct{})
	var stopOnce sync.Once
	fatal := false
	halt := func() { stopOnce.Do(func() { close(stop) }) }

	// The listener is retried every loop turn until the HA address exists (networkd may not have configured it yet): the node stays held meanwhile.
	g.Listener = func() error {
		mu.Lock()
		defer mu.Unlock()
		ln, err := o.Listen(addr)
		if err != nil {
			return err
		}
		srv = serveSync(ln, g)
		return nil
	}
	g.Ready = func() {
		c, err := listenControl(paths.RP(o.Root, paths.HAGuardSocket), g)
		if err != nil {
			sys.Log("cannot bind " + paths.HAGuardSocket + ": " + err.Error())
			mu.Lock()
			fatal = true
			mu.Unlock()
			halt()
			return
		}
		mu.Lock()
		ctl = c
		mu.Unlock()
		o.Notify("READY=1")
	}

	sigDone := make(chan struct{})
	go func() {
		defer close(sigDone)
		for {
			select {
			case <-stop:
				return
			case s := <-o.Signals:
				switch s {
				case syscall.SIGTERM, syscall.SIGINT:
					holder := g.HoldsWAN()
					g.Stop() // a stop is not a failed takeback (R-SW-21)
					if hook != nil {
						hook.GracefulStop(12 * time.Second) // the holder is fenced, then gives the lease back (contract 9.5)
					}
					if !holder { // R-HA-42: a standby says so on the link-local paths; a holder without a witness has not stopped using the WAN and sends no knell (today's stop)
						llp.SendBye("standby", 0, "stop")
					}
					halt()
					return
				case syscall.SIGHUP:
					// The whole reload holds mu: the listener hook cannot bind the old address between Reload and the rebind.
					mu.Lock()
					reload(g, sys, llp, o.Root, o.Config, func(newAddr string) {
						addr = newAddr
						if srv != nil {
							srv.close()
							srv = nil
						}
					})
					mu.Unlock()
					select { // R-HA-58: the list may have changed with the configuration
					case repin <- struct{}{}:
					default:
					}
				}
			}
		}
	}()

	g.Run(stop)
	halt()
	<-sigDone
	mu.Lock()
	defer mu.Unlock()
	if srv != nil {
		srv.close()
	}
	if ctl != nil {
		ctl.close()
	}
	if fatal {
		return 1
	}
	return 0
}

// reload is SIGHUP (R-SW-22): the config and the key are read again; whatever is wrong refuses the reload and the running settings stay.
func reload(g *ha.Guard, sys *System, llp *llPaths, root, config string, rebind func(addr string)) {
	refuse := func(f string, a ...any) { sys.Log("reload refused, " + fmt.Sprintf(f, a...)) }
	m, err := LoadConfig(root, config)
	if err != nil {
		refuse("the config does not load: %v", err)
		return
	}
	cfg, keyFile, err := BuildConfig(m)
	if err != nil {
		refuse("%v (the running settings stay)", err)
		return
	}
	key, err := LoadKey(root, keyFile)
	if err != nil {
		refuse("%v", err)
		return
	}
	if _, err := g.Reload(cfg, key); err != nil {
		return
	}
	if added, removed := llp.Reload(m, key); len(added)+len(removed) > 0 { // Q-HA-9
		sys.Log(fmt.Sprintf("reloaded: link-local paths added %v, removed %v", added, removed))
	}
	sys.SetPeer(net.JoinHostPort(cfg.HAPeer, strconv.Itoa(cfg.SyncPort)))
	if g.NeedRebind() {
		rebind(net.JoinHostPort(cfg.HAAddr, strconv.Itoa(cfg.SyncPort)))
	}
}
