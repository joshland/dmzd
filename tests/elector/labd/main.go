// SPDX-License-Identifier: GPL-2.0-only

// labd is the lab host for keepalive-dmzd's election core (docs/dev/ELECTOR-TORTURE.md, layer 2): it runs internal/ha/elector over real sockets and
// real addresses inside a network namespace. It is a test tool, not the guard: IPv6 link-local multicast adverts signed with an HMAC, the VIPs as
// kernel address lifetimes set with `ip`, the announcement by arping, the epoch in a file. tests/elector/lab.py starts it beside keepalived for the
// same scenarios and compares the two.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/elector"
)

type frame struct {
	A json.RawMessage `json:"a"`
	S string          `json:"s"`
}

type event struct {
	path string
	adv  elector.Advert
}

var (
	id      = flag.String("id", "", "this node's id")
	peers   = flag.String("peers", "", "comma-separated ids of the other nodes")
	prio    = flag.Int("prio", 100, "base priority")
	preempt = flag.Bool("preempt", false, "preempt a lower-ranked master")
	pdelay  = flag.Duration("preempt-delay", 0, "preempt delay")
	advert  = flag.Duration("advert", time.Second, "advert interval")
	grace   = flag.Duration("grace", 0, "startup grace (default three dead intervals)")
	vips    = flag.String("vips", "", "VIPs as prefix@device, comma separated, e.g. 10.77.0.1/24@lan0,10.77.2.1/24@wan0 (every device's carrier is tracked)")
	hb      = flag.String("hb", "ha0", "comma-separated heartbeat interfaces")
	dir     = flag.String("dir", ".", "state directory (epoch, maint file)")
	key     = flag.String("key", "lab", "HMAC key")
	port    = flag.Int("port", 7946, "heartbeat UDP port")
)

func logf(kind, f string, a ...any) {
	fmt.Fprintf(os.Stderr, "%d %s %s %s\n", time.Now().UnixNano(), *id, kind, fmt.Sprintf(f, a...))
}

func sign(b []byte) string {
	m := hmac.New(sha256.New, []byte(*key))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

func readEpoch() uint64 {
	b, err := os.ReadFile(filepath.Join(*dir, "epoch"))
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func writeEpoch(n uint64) {
	tmp := filepath.Join(*dir, "epoch.tmp")
	if os.WriteFile(tmp, []byte(strconv.FormatUint(n, 10)+"\n"), 0o600) == nil {
		os.Rename(tmp, filepath.Join(*dir, "epoch"))
	}
}

func sh(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		logf("exec-error", "%s %v: %v %s", name, args, err, strings.TrimSpace(string(out)))
	}
	return err
}

type vipSpec struct{ cidr, dev string }

var vipList []vipSpec

func linkUp(name string) bool {
	ifc, err := net.InterfaceByName(name)
	return err == nil && ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
}

// carrierDown (the carrier rule of docs/spec/ha-elector.md): a VIP device without carrier, or every heartbeat interface without carrier (one heartbeat interface that is up keeps a
// path to the peer, so a master whose HA link alone is down stays master while the segment heartbeat is heard; with no heartbeat
// interface left it cannot learn that the peer took over, and leaves the VIPs as keepalived's FAULT does).
func carrierDown() bool {
	for _, v := range vipList {
		if !linkUp(v.dev) {
			return true
		}
	}
	any := false
	for _, name := range strings.Split(*hb, ",") {
		if name = strings.TrimSpace(name); name != "" {
			any = true
			if linkUp(name) {
				return false
			}
		}
	}
	return any
}

func readInputs() elector.Inputs {
	in := elector.Inputs{CarrierDown: carrierDown()}
	if _, err := os.Stat(filepath.Join(*dir, "maint")); err == nil {
		in.Maintenance = true
	}
	if _, err := os.Stat(filepath.Join(*dir, "limiter")); err == nil {
		in.LimiterHeld = true
	}
	return in
}

type path struct {
	name string
	conn *net.UDPConn
	dst  *net.UDPAddr
	fd   int // read by the main loop only (one reader: a second one would hold the socket's read lock while it waits)
}

func openPaths() []*path {
	var ps []*path
	for _, name := range strings.Split(*hb, ",") {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			logf("fatal", "interface %s: %v", name, err)
			os.Exit(2)
		}
		grp := &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: *port, Zone: name}
		conn, err := net.ListenMulticastUDP("udp6", ifc, grp)
		if err != nil {
			logf("fatal", "listen %s: %v", name, err)
			os.Exit(2)
		}
		p := &path{name: name, conn: conn, dst: grp}
		if rc, err := conn.SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) { p.fd = int(fd) })
		}
		ps = append(ps, p)
	}
	return ps
}

// wait blocks until a path's socket is readable or the timeout passes (select(2): the loop is single-threaded).
func wait(ps []*path, timeout time.Duration) {
	var set syscall.FdSet
	maxfd := 0
	for _, p := range ps {
		set.Bits[p.fd/64] |= 1 << (uint(p.fd) % 64)
		maxfd = max(maxfd, p.fd)
	}
	if timeout < 0 {
		timeout = 0
	}
	tv := syscall.NsecToTimeval(int64(timeout))
	syscall.Select(maxfd+1, &set, nil, nil, &tv)
}

// parse checks a frame's signature and decodes its advert.
func parse(b []byte) (elector.Advert, bool) {
	var f frame
	if json.Unmarshal(b, &f) != nil || !hmac.Equal([]byte(f.S), []byte(sign(f.A))) {
		return elector.Advert{}, false
	}
	var a elector.Advert
	if json.Unmarshal(f.A, &a) != nil {
		return elector.Advert{}, false
	}
	return a, true
}

// drain reads, without waiting, every frame already in a path's socket (the host contract of the core: everything that arrived before a
// Tick is delivered before it). A starved host otherwise ticks first, finds its view of the peers stale and takes MASTER from a live one
// (lab cpu-cap, 2026-12-10).
func drain(p *path, out []event) []event {
	buf := make([]byte, 2048)
	for {
		n, _, err := syscall.Recvfrom(p.fd, buf, syscall.MSG_DONTWAIT)
		if err != nil || n <= 0 {
			return out
		}
		if a, ok := parse(buf[:n]); ok {
			out = append(out, event{p.name, a})
		}
	}
}

// secs is a kernel address lifetime for a deadline on the core's clock: whole seconds, rounded down (valid_lft counts in seconds).
func secs(until, now time.Duration) int {
	return int((until - now) / time.Second)
}

func main() {
	flag.Parse()
	for _, e := range strings.Split(*vips, ",") {
		if c, d, ok := strings.Cut(e, "@"); ok {
			vipList = append(vipList, vipSpec{c, d})
		}
	}
	if *id == "" || len(vipList) == 0 {
		fmt.Fprintln(os.Stderr, "labd: -id and -vips are required")
		os.Exit(2)
	}
	var peerIDs []string
	for _, p := range strings.Split(*peers, ",") {
		if p != "" {
			peerIDs = append(peerIDs, p)
		}
	}
	cfg := elector.Config{ID: *id, Peers: peerIDs, Priority: *prio, Preempt: *preempt, PreemptDelay: *pdelay, AdvertInterval: *advert, StartupGrace: *grace, Epoch: readEpoch()}
	m := elector.New(cfg, uint64(time.Now().UnixNano())|1)
	paths := openPaths()
	t0 := time.Now()
	now := func() time.Duration { return time.Since(t0) }
	var lastRefresh time.Time

	exec1 := func(acts []elector.Action) {
		for _, a := range acts {
			switch a.Kind {
			case elector.ActSend:
				b, _ := json.Marshal(a.Advert)
				fb, _ := json.Marshal(frame{A: b, S: sign(b)})
				for _, p := range paths {
					p.conn.WriteToUDP(fb, p.dst)
				}
			case elector.ActPersistEpoch:
				writeEpoch(a.Epoch)
			case elector.ActAddVIPs:
				lt := strconv.Itoa(max(secs(a.Until, now()), 1))
				for _, v := range vipList {
					sh("ip", "addr", "replace", v.cidr, "dev", v.dev, "valid_lft", lt, "preferred_lft", lt)
				}
				lastRefresh = time.Now()
				logf("vip-add", "epoch=%d why=%s", a.Epoch, a.Reason)
			case elector.ActRefreshVIPs:
				if time.Since(lastRefresh) >= 500*time.Millisecond {
					for _, v := range vipList {
						lt := secs(a.Until, now()) // computed at the call: a starved host's late refresh does not outlive the takeover (the VIP lease)
						if lt < 1 {
							break
						}
						sh("ip", "addr", "replace", v.cidr, "dev", v.dev, "valid_lft", strconv.Itoa(lt), "preferred_lft", strconv.Itoa(lt))
					}
					lastRefresh = time.Now()
				}
			case elector.ActRemoveVIPs:
				for i := len(vipList) - 1; i >= 0; i-- {
					sh("ip", "addr", "del", vipList[i].cidr, "dev", vipList[i].dev)
				}
				logf("vip-del", "why=%s", a.Reason)
			case elector.ActAnnounce:
				for _, v := range vipList {
					ip, _, _ := net.ParseCIDR(v.cidr)
					go func(dev, addr string) {
						sh("arping", "-U", "-c", "3", "-I", dev, addr)
						sh("arping", "-A", "-c", "2", "-I", dev, addr)
					}(v.dev, ip.String())
				}
			case elector.ActNotify:
				logf("state", "%s why=%q epoch=%d", a.State, a.Reason, m.Epoch())
			}
		}
	}

	// stale VIPs from a previous process are removed at start, as the host will do
	for _, v := range vipList {
		exec.Command("ip", "addr", "del", v.cidr, "dev", v.dev).Run()
	}
	exec1(m.Start(now(), readInputs()))
	logf("started", "epoch=%d prio=%d", cfg.Epoch, cfg.Priority)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	in := readInputs()
	next := time.Now().Add(100 * time.Millisecond)
	for {
		// one thread: wait for a frame or the next tick; whatever is in the sockets is delivered first, so a Tick never runs on a view older
		// than the frames already here (the core's host contract)
		wait(paths, time.Until(next))
		select {
		case <-sig:
			exec1(m.Shutdown(now()))
			logf("stopped", "clean")
			return
		default:
		}
		var pend []event
		for _, p := range paths {
			pend = drain(p, pend)
		}
		for _, e := range pend {
			exec1(m.Recv(now(), e.path, e.adv))
		}
		if time.Now().Before(next) {
			continue
		}
		next = next.Add(100 * time.Millisecond)
		if time.Until(next) < 0 { // the host did not run for a while: tick once now, not once per missed tick
			next = time.Now().Add(100 * time.Millisecond)
		}
		if n := readInputs(); n != in {
			in = n
			exec1(m.SetInputs(now(), in))
		}
		exec1(m.Tick(now()))
	}
}
