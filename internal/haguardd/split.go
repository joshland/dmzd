// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/elector"
	electorhost "git.ashbyte.com/Firewallers/dmzd/internal/ha/elector/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// SplitNotify is the notify script of a split pair (R-ELECT-19): the one keepalived ran, called the same way, `notify.sh <slice> <STATE>`.
const SplitNotify = "/usr/lib/dmz/ha/notify.sh"

// SplitPreemptDelay is the hold-down before a returning owner takes its slice back when ha.preempt is true (R-SPLIT-5).
const SplitPreemptDelay = 300 * time.Second

// SplitStateDir holds the elector's epoch hint per slice (R-ELECT-9, Q-HA-52).
const SplitStateDir = "/var/lib/dmz/elector"

// SplitConfig is the elector host's configuration of a split node (R-SPLIT-11, R-ELECT-17): one election per slice, priority 150 for the
// slices this node owns and 100 for the rest (R-SPLIT-4), each slice's LAN VIPs in zone order and then its WAN VIP (R-ELECT-12), and a
// heartbeat path on the HA link and on every LAN zone, each to the peer's fixed link-local address (R-SPLIT-12). The WAN is never a path
// (R-ELECT-17: an ISP may filter link-local). The inputs, the notify chain and the log are the caller's.
func SplitConfig(m *model.Model, key []byte) (electorhost.Config, error) {
	if !m.SplitLive() {
		return electorhost.Config{}, fmt.Errorf("not a split-ha node")
	}
	_, peerLL, _ := m.SplitLL()
	peer := "secondary"
	if m.Ha.Role == "secondary" {
		peer = "primary"
	}
	cfg := electorhost.Config{Node: m.Ha.Role, Peer: peer, Pair: strconv.FormatInt(m.Ha.Vrid, 10), Key: key, Preempt: m.Ha.Preempt,
		AdvertInterval: time.Second, StateDir: SplitStateDir}
	if m.Ha.Preempt { // R-SPLIT-5 (Q-HA-48): a returning owner takes its slice back after the hold-down, never at once
		cfg.PreemptDelay = SplitPreemptDelay
	}
	devs := []string{m.Ha.Link.Name}
	for _, l := range m.Lans {
		if l.Name != m.Ha.Link.Name {
			devs = append(devs, l.Name)
		}
	}
	for _, d := range devs {
		cfg.Paths = append(cfg.Paths, electorhost.Path{Dev: d, Peer: peerLL, HALink: d == m.Ha.Link.Name}) // Q-HA-54 B: the direct cable
	}
	for _, s := range m.Ha.Split.Slices {
		e := electorhost.Election{Name: s.Name, Priority: 100}
		if s.Owner == m.Ha.Role {
			e.Priority = 150
		}
		for _, v := range s.Lan {
			e.VIPs = append(e.VIPs, electorhost.VIP{Prefix: netip.PrefixFrom(v.Vip.Addr, v.Vip.Net.Bits()), Dev: v.Zone})
		}
		if s.Wan != nil {
			e.VIPs = append(e.VIPs, electorhost.VIP{Prefix: netip.PrefixFrom(s.Wan.Addr, s.Wan.Net.Bits()), Dev: m.Wan.Name})
		}
		cfg.Elections = append(cfg.Elections, e)
	}
	return cfg, nil
}

// wanCheck is the WAN gateway check of a split node (R-ELECT-18, R-HA-3's dmz_wan_check): an ARP probe from 0.0.0.0 (RFC 5227), since a
// node that holds no slice has no IPv4 address to ping from (R-SPLIT-12). Down after fall failures in a row, up again after two answers.
type wanCheck struct {
	mu       sync.Mutex
	down     bool
	fails    int
	oks      int
	fall     int
	probe    func() bool
	interval time.Duration
}

func (w *wanCheck) observe(ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ok {
		w.fails, w.oks = 0, w.oks+1
		if w.down && w.oks >= 2 {
			w.down = false
		}
		return
	}
	w.oks, w.fails = 0, w.fails+1
	if w.fails >= w.fall {
		w.down = true
	}
}

func (w *wanCheck) isDown() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.down }

func (w *wanCheck) run(ctx context.Context) {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		w.observe(w.probe())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// maintOn reads the maintenance file (R-HA-5: "1" demotes this node by 80).
func maintOn(root string) bool {
	b, err := os.ReadFile(root + paths.HAMaintFile)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// runSplit is dmz-ha-guard on a split node (R-SPLIT-11, SPLIT-HA-ROUND1 step 4): it runs keepalive-dmzd's elections and nothing of the guard
// of a VIP or shared-WAN pair (no sync channel, no hold file: keepalived does not run here). It stops on SIGTERM with the clean stop of
// R-ELECT-11 (a STOP advert, then the VIPs go). A SIGHUP reads the document again and reports whether the elections changed: the change takes
// effect at the next start, since restarting the elector would hand every slice this node holds to the peer.
func runSplit(o Options, m *model.Model, key []byte) int {
	logf := func(f string, a ...any) { fmt.Fprintf(o.Stderr, "dmz-ha-guard: "+f+"\n", a...) }
	cfg, err := SplitConfig(m, key)
	if err != nil {
		logf("%v", err)
		return 1
	}
	cfg.StateDir = o.Root + cfg.StateDir
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		logf("the epoch hints are not kept: %v", err)
		cfg.StateDir = ""
	}
	cfg.Log = logf
	var gw netip.Addr
	if m.Wan.Gateway != nil {
		gw = *m.Wan.Gateway
	}
	wc := &wanCheck{fall: int(m.Ha.WanFall()), interval: 2 * time.Second, probe: func() bool {
		if !gw.IsValid() {
			return true
		}
		_, err := electorhost.ARPProbe(m.Wan.Name, gw, time.Second)
		return err == nil
	}}
	cfg.Inputs = func() elector.Inputs { // R-HA-59: the persistent hold is FAULT on every slice (no VIP), as a lost carrier is
		return elector.Inputs{Maintenance: maintOn(o.Root), WANDown: wc.isDown(), CarrierDown: holdflag.On(o.Root + paths.HAHeldFile)}
	}
	// Q-HA-54 C: the key before a rotation, if the admin kept it beside the key (<sync_key_file>.prev); A: a peer heard with another key
	if prev, err := LoadKey(o.Root, m.Ha.SyncKeyFile+".prev"); err == nil {
		cfg.PrevKey = prev
		logf("split-ha: frames signed with the previous key (%s.prev) are accepted too (Q-HA-54)", m.Ha.SyncKeyFile)
	}
	km := &keyMismatch{file: o.Root + paths.HAKeyMismatch, log: logf}
	os.Remove(km.file)
	cfg.Mismatch = km.seen
	cfg.Notify = func(slice string, st elector.State, why string) {
		cmd := exec.Command(o.Root+SplitNotify, slice, st.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			logf("elector %s: %s %s (%s): notify failed: %v %s", slice, SplitNotify, st, why, err, strings.TrimSpace(string(out)))
		}
	}
	k, err := electorhost.OpenKernel(logf)
	if err != nil {
		logf("netlink: %v", err)
		return 1
	}
	devs := make([]string, 0, len(cfg.Paths))
	for _, p := range cfg.Paths {
		devs = append(devs, p.Dev)
	}
	self, _, _ := m.SplitLL()
	tr, err := electorhost.OpenTransport(devs, self, ll.DefaultPort, 10*time.Second)
	if err != nil {
		logf("heartbeat sockets: %v", err)
		return 1
	}
	defer tr.Close()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go wc.run(ctx)
	h := electorhost.New(cfg, k, tr)
	done := make(chan struct{})
	go func() { defer close(done); h.Run(ctx) }()
	o.Notify("READY=1")
	logf("split-ha: elector running, %d slice(s) over %s (R-SPLIT-11)", len(cfg.Elections), strings.Join(devs, ", "))
	for {
		select {
		case <-done:
			logf("elector stopped")
			return 1
		case sig := <-o.Signals:
			switch sig {
			case syscall.SIGTERM, syscall.SIGINT:
				o.Notify("STOPPING=1")
				stop()
				<-done
				return 0
			case syscall.SIGHUP:
				nm, err := LoadConfig(o.Root, o.Config)
				if err != nil {
					logf("reload refused: %v", err)
					continue
				}
				nc, err := SplitConfig(nm, key)
				if err != nil || !sameElections(cfg, nc) {
					logf("reload: the slices, paths or priorities changed; they take effect at the next start of dmz-ha-guard (a restart hands this node's slices to the peer)")
					continue
				}
				logf("reload: the elections are unchanged")
			}
		}
	}
}

// sameElections reports whether two configurations elect the same way.
func sameElections(a, b electorhost.Config) bool {
	return fmt.Sprint(a.Paths, a.Elections, a.Preempt, a.Node, a.Pair) == fmt.Sprint(b.Paths, b.Elections, b.Preempt, b.Node, b.Pair)
}

// keyMismatch records the peer heard with another heartbeat key (Q-HA-54 A) in paths.HAKeyMismatch, at most once a second, for the alert engine
// (AL-HA-34), `dmzctl doctor` and `dmzctl ha status`, and says so in the journal once a minute.
type keyMismatch struct {
	file          string
	log           func(string, ...any)
	devs          map[string]time.Time
	wrote, logged time.Time
	now           func() time.Time
}

func (k *keyMismatch) seen(dev string) {
	now := time.Now()
	if k.now != nil {
		now = k.now()
	}
	if k.devs == nil {
		k.devs = map[string]time.Time{}
	}
	k.devs[dev] = now
	if now.Sub(k.wrote) < time.Second {
		return
	}
	k.wrote = now
	var devs []string
	for d, t := range k.devs {
		if now.Sub(t) < 10*time.Second {
			devs = append(devs, d)
		}
	}
	sort.Strings(devs)
	b, _ := json.Marshal(map[string]any{"at": now.Unix(), "paths": devs})
	if err := os.WriteFile(k.file+".tmp", append(b, '\n'), 0o644); err == nil {
		os.Rename(k.file+".tmp", k.file)
	}
	if now.Sub(k.logged) >= time.Minute {
		k.logged = now
		k.log("split-ha: the peer is heard on %s but its heartbeat key differs (ha.sync_key_file); no takeover on the HA link while it lasts (Q-HA-54, AL-HA-34)", strings.Join(devs, ", "))
	}
}
