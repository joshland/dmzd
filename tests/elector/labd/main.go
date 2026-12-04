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
}

func openPaths(events chan<- event) []*path {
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
		ps = append(ps, p)
		go func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				var f frame
				if json.Unmarshal(buf[:n], &f) != nil || !hmac.Equal([]byte(f.S), []byte(sign(f.A))) {
					continue
				}
				var a elector.Advert
				if json.Unmarshal(f.A, &a) != nil {
					continue
				}
				events <- event{p.name, a}
			}
		}()
	}
	return ps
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
	events := make(chan event, 256)
	paths := openPaths(events)
	t0 := time.Now()
	now := func() time.Duration { return time.Since(t0) }
	var lastRefresh time.Time
	lifetime := strconv.Itoa(int(m.VIPLifetime().Seconds()))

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
				for _, v := range vipList {
					sh("ip", "addr", "replace", v.cidr, "dev", v.dev, "valid_lft", lifetime, "preferred_lft", lifetime)
				}
				lastRefresh = time.Now()
				logf("vip-add", "epoch=%d why=%s", a.Epoch, a.Reason)
			case elector.ActRefreshVIPs:
				if time.Since(lastRefresh) >= 500*time.Millisecond {
					for _, v := range vipList {
						sh("ip", "addr", "replace", v.cidr, "dev", v.dev, "valid_lft", lifetime, "preferred_lft", lifetime)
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
	tick := time.NewTicker(100 * time.Millisecond)
	in := readInputs()
	for {
		select {
		case <-sig:
			exec1(m.Shutdown(now()))
			logf("stopped", "clean")
			return
		case e := <-events:
			exec1(m.Recv(now(), e.path, e.adv))
		case <-tick.C:
			if n := readInputs(); n != in {
				in = n
				exec1(m.SetInputs(now(), in))
			}
			exec1(m.Tick(now()))
		}
	}
}
