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

// epochWriter writes the epoch file off the loop (Q-HA-52 B): the loop hands over the newest epoch and never waits; a write stuck on a hung
// disk only delays the hint, and later epochs overwrite the one still waiting.
func epochWriter() func(uint64) {
	ch := make(chan uint64, 1)
	go func() {
		for n := range ch {
			writeEpoch(n)
			logf("epoch-written", "epoch=%d", n)
		}
	}()
	return func(n uint64) {
		select {
		case ch <- n:
		default:
			select { // replace the waiting one with the newer
			case <-ch:
			default:
			}
			select {
			case ch <- n:
			default:
			}
		}
	}
}

// wallFloor is the wall clock as an epoch: milliseconds since 2026-01-01 UTC (Q-HA-52 B).
func wallFloor() uint64 {
	return uint64(time.Since(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Milliseconds())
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

var addrMode = flag.String("addr", "netlink", "how the VIPs are set: netlink (in-process, the design) or ip (exec per action, the comparison)")

var rtnl *nl

// setVIP adds or refreshes (lifetime > 0) or removes (lifetime < 0) one VIP, in-process or by `ip`.
func setVIP(v vipSpec, lifetime int) {
	if *addrMode == "ip" {
		if lifetime < 0 {
			sh("ip", "addr", "del", v.cidr, "dev", v.dev)
			return
		}
		lt := strconv.Itoa(lifetime)
		sh("ip", "addr", "replace", v.cidr, "dev", v.dev, "valid_lft", lt, "preferred_lft", lt)
		return
	}
	if err := rtnl.addr(lifetime >= 0, v.cidr, v.dev, max(lifetime, 0)); err != nil {
		logf("netlink-error", "%v", err)
	}
}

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

// The carrier is learnt from rtnetlink link events (RTMGRP_LINK), not polled: a poll dumps every link each tick (net.InterfaceByName), most of
// the host's CPU, and sees a carrier loss only at the next tick.
var (
	linkFD  = -1
	carrier bool // carrierDown(), as of the last link event
)

func openLinkEvents() {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		logf("fatal", "rtnetlink link events: %v", err)
		os.Exit(2)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: syscall.RTNLGRP_LINK}); err != nil {
		logf("fatal", "rtnetlink link events: %v", err)
		os.Exit(2)
	}
	linkFD = fd
	carrier = carrierDown()
}

// linkChanged drains the link events; on any (or an overflow, which loses some) the carrier is read again.
func linkChanged() bool {
	buf := make([]byte, 16384)
	got := false
	for {
		n, _, err := syscall.Recvfrom(linkFD, buf, syscall.MSG_DONTWAIT)
		if err == syscall.ENOBUFS {
			got = true
			continue
		}
		if err != nil || n <= 0 {
			break
		}
		got = true
	}
	if got {
		carrier = carrierDown()
	}
	return got
}

func readInputs() elector.Inputs {
	in := elector.Inputs{CarrierDown: carrier}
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
			rc.Control(func(fd uintptr) {
				p.fd = int(fd)
				// ListenMulticastUDP binds the wildcard [::]:port, and IPv6 delivers a group's frames to every socket on the port
				// (IPV6_MULTICAST_ALL is on by default): without these, the HA link's socket also queues the LAN's frames, a LAN flood fills it,
				// and the peer's real adverts on the HA link are dropped (lab flood-hard, 2026-12-11: a takeover and 1 to 3 s of two holders).
				if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name); err != nil {
					logf("fatal", "bind %s to its device: %v", name, err)
					os.Exit(2)
				}
				syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6MulticastAll, 0)
			})
		}
		ps = append(ps, p)
	}
	return ps
}

// wait blocks until a path's socket is readable or the timeout passes (select(2): the loop is single-threaded).
func wait(ps []*path, timeout time.Duration) {
	var set syscall.FdSet
	maxfd := 0
	fds := []int{linkFD}
	for _, p := range ps {
		fds = append(fds, p.fd)
	}
	for _, fd := range fds {
		if fd >= 0 {
			set.Bits[fd/64] |= 1 << (uint(fd) % 64)
			maxfd = max(maxfd, fd)
		}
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
// A drain reads at most maxDrain frames: a flooded socket is never empty, and an unbounded drain would starve the tick (the advert, the refresh).
func drain(p *path, out []event) []event {
	buf := make([]byte, 2048)
	for i := 0; i < maxDrain; i++ {
		n, _, err := syscall.Recvfrom(p.fd, buf, syscall.MSG_DONTWAIT)
		if err != nil || n <= 0 {
			return out
		}
		if a, ok := parse(buf[:n]); ok {
			out = append(out, event{p.name, a})
		}
	}
	return out
}

const maxDrain = 256

const ipv6MulticastAll = 29 // IPV6_MULTICAST_ALL, linux/in6.h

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
	cfg := elector.Config{ID: *id, Peers: peerIDs, Priority: *prio, Preempt: *preempt, PreemptDelay: *pdelay, AdvertInterval: *advert, StartupGrace: *grace, Epoch: readEpoch(), Floor: wallFloor}
	persist := epochWriter()
	m := elector.New(cfg, uint64(time.Now().UnixNano())|1)
	if *addrMode != "ip" {
		var err error
		if rtnl, err = openNL(); err != nil {
			logf("fatal", "rtnetlink: %v", err)
			os.Exit(2)
		}
	}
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
				persist(a.Epoch)
			case elector.ActAddVIPs:
				lt := max(secs(a.Until, now()), 1)
				for _, v := range vipList {
					setVIP(v, lt)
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
						setVIP(v, lt)
					}
					lastRefresh = time.Now()
				}
			case elector.ActRemoveVIPs:
				for i := len(vipList) - 1; i >= 0; i-- {
					setVIP(vipList[i], -1)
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
	openLinkEvents()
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
		if linkChanged() { // a carrier change is acted on at once, not at the next tick
			if n := readInputs(); n != in {
				in = n
				exec1(m.SetInputs(now(), in))
			}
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
