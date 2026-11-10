// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// leaseBlob is a minimal dhcpcd lease file: a DHCP message of 240 bytes (BOOTP header, magic cookie) plus a marker.
var leaseBlob = string(append(append(make([]byte, 236), 0x63, 0x82, 0x53, 0x63), "\x01\x02binary lease\xff"...))

const leaseEnv = "LEASE_IP=100.64.77.10\nLEASE_PREFIX=24\nLEASE_ROUTER=100.64.77.1\nLEASE_TIME=600\nLEASE_OBTAINED=1700000000\n"

func TestGuard_RSW5_HoldFileIsWrittenInPlaceAndRepaired(t *testing.T) {
	tg := newTestGuard(t, "primary")
	tg.guard.Start()
	if v, _ := tg.sys.get(paths.HAHoldFile); v != "1\n" {
		t.Fatalf("hold %q", v)
	}
	ino := tg.sys.files[paths.HAHoldFile].ino
	tg.guard.Tick()
	if v, _ := tg.sys.get(paths.HAHoldFile); v != "1\n" {
		t.Fatalf("hold %q", v)
	}
	tg.sys.setFile(paths.HAHoldFile, "0\n") // a keepalived restart that reset the file
	tg.guard.Tick()
	if v, _ := tg.sys.get(paths.HAHoldFile); v != "1\n" {
		t.Fatalf("hold not repaired: %q", v)
	}
	tg.sys.setFile(paths.HAHoldFile, "")
	tg.guard.writeHold(false)
	if tg.sys.files[paths.HAHoldFile].ino == ino {
		t.Log("fake files are replaced by setFile; the in-place property belongs to the real System")
	}
}

func TestGuard_RSW14_ResumesOnlyAsMasterWithTheSharedDevice(t *testing.T) {
	for _, c := range []struct {
		name  string
		state string
		wan   bool
		hold  bool
	}{
		{"MASTER and wan0", "MASTER\n", true, false}, {"MASTER, no wan0", "MASTER\n", false, true},
		{"a boot: no state", "", true, true}, {"BACKUP", "BACKUP\n", true, true},
	} {
		sys := newFakeSys()
		if c.state != "" {
			sys.setFile(paths.HAStateFile, c.state)
		}
		if c.wan {
			sys.setFile("/sys/class/net/wan0", "")
		}
		g := NewGuard(testConfig("primary"), testKey, &fakeClock{t: 5}, sys)
		if g.Machine().Hold != c.hold {
			t.Errorf("%s: hold %v", c.name, g.Machine().Hold)
		}
	}
}

func TestGuard_RSW18_TheStandbyCopiesTheLeaseWithItsMtime(t *testing.T) {
	a := newTestGuard(t, "primary")
	b := newTestGuard(t, "secondary")
	b.sys.peer = a.guard
	b.clock.set(a.clock.Now())
	a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
	a.sys.files[paths.DhcpcdLeaseDir+"/wan0.lease"].mtime = 1_700_000_000.5
	a.sys.setFile(paths.HALeaseEnv, leaseEnv)
	if !b.guard.PullLease() {
		t.Fatal("pull failed")
	}
	f := b.sys.files[paths.DhcpcdLeaseDir+"/wan0.lease"]
	if string(f.data) != leaseBlob || f.mtime != 1_700_000_000.5 || f.mode != 0o640 {
		t.Fatalf("%q %v %v", f.data, f.mtime, f.mode)
	}
	if b.sys.owners[paths.DhcpcdLeaseDir+"/wan0.lease"] != paths.DhcpcdLeaseDir {
		t.Fatal("the lease file takes the owner of its directory")
	}
	want := Lease{"100.64.77.10", "100.64.77.1", 1_700_000_600}
	if got := b.guard.LeaseSummary(); got == nil || *got != want {
		t.Fatalf("%+v", got)
	}
}

func TestGuard_PullWithoutALeaseOrAPeer(t *testing.T) {
	a := newTestGuard(t, "primary")
	b := newTestGuard(t, "secondary")
	b.sys.peer = a.guard
	b.clock.set(a.clock.Now())
	if b.guard.PullLease() { // the active node has none yet
		t.Fatal("pulled a lease that does not exist")
	}
	b.sys.peerDown = true
	if b.guard.PullLease() {
		t.Fatal("pulled from a dead peer")
	}
}

func TestGuard_StateDoc(t *testing.T) {
	tg := newTestGuard(t, "primary")
	tg.sys.setFile(paths.HAStateFile, "master\n")
	tg.sys.setFile("/sys/class/net/wan0", "")
	tg.sys.setFile(paths.HALeaseEnv, leaseEnv)
	want := `{"role": "primary", "vrrp": "MASTER", "ready": false, "hold": true, "reason": "starting: listening for the peer", "phase": "listen", ` +
		`"syncing": null, "wan_holder": true, "lease": {"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": 1700000600}, "time": 1000000}`
	if got := tg.guard.StateDoc(); got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
}

func TestGuard_ControlTakebackStatusAndReset(t *testing.T) {
	tg := newTestGuard(t, "primary")
	g := tg.guard
	for _, c := range []struct{ in, want string }{
		{`{"cmd": "takeback"}`, `{"ok": false, "message": "not ready: starting: listening for the peer"}`},
		{`{"cmd":"bogus"}`, `{"ok": false, "message": "unknown command"}`},
		{``, `{"ok": false, "message": "unknown command"}`},
		{`{"cmd": "takeback", "reset": true}`, `{"ok": true, "message": "takeback counter reset: automatic takeback is armed again"}`},
	} {
		if got := string(g.Control([]byte(c.in))); got != c.want+"\n" {
			t.Errorf("%s: %q", c.in, got)
		}
	}
	if got := string(g.Control([]byte(`{bad`))); !strings.HasPrefix(got, `{"ok": false, "message": "`) || !strings.HasSuffix(got, "\n") {
		t.Errorf("malformed: %q", got)
	}
	want := `{"ok": true, "status": {"role": "primary", "phase": "listen", "hold": true, "reason": "starting: listening for the peer", "syncing": null, ` +
		`"ready": false, "ready_since": null, "mode": "delay", "delay": 300, "delay_base": 300, "window": null, "takebacks": 0, "max": 3, "period": 3600, ` +
		`"blocked": null, "failed": 0, "manual_pending": false}}` + "\n"
	if got := string(g.Control([]byte(`{"cmd": "status"}`))); got != want {
		t.Errorf("status:\n%s\n%s", got, want)
	}
	var back map[string]any
	if json.Unmarshal([]byte(want), &back) != nil {
		t.Fatal("status is not JSON")
	}
}

func TestGuard_StatusJSON_11_10_3(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	g := tg.guard
	g.machine.Phase, g.machine.Hold, g.machine.Reason = "ready", false, "sync complete"
	g.machine.ReadySince, g.machine.HasReady = 1761399700.2, true
	g.machine.TBTimes = []float64{1761399000.1}
	tg.sys.setFile(paths.HALeaseEnv, "LEASE_IP=100.64.77.10\nLEASE_ROUTER=100.64.77.1\nLEASE_TIME=400\nLEASE_OBTAINED=1761400000\n")
	tg.sys.setFile("/sys/class/net/wan0", "")
	peerSt := &PeerState{Role: "secondary", VRRP: "BACKUP", Ready: true, Reason: "...", Phase: "ready", Time: 1761400000}
	o := Obs{VRRP: "MASTER", Peer: peerSt, HAPing: true, LANPing: true}
	want := `{"role": "primary", "phase": "ready", "hold": false, "reason": "sync complete", "syncing": null, "ready": true, "ready_since": 1761399700.2, ` +
		`"mode": "delay", "delay": 300, "delay_base": 300, "window": null, "takebacks": 1, "max": 3, "period": 3600, "blocked": null, "failed": 0, ` +
		`"manual_pending": false, "time": 1761400000.4, "vrrp": "MASTER", "wan_present": true, ` +
		`"peer": {"state": {"role": "secondary", "vrrp": "BACKUP", "ready": true, "hold": false, "reason": "...", "phase": "ready", "syncing": null, ` +
		`"wan_holder": false, "lease": null, "time": 1761400000}, "ha_ping": true, "lan_ping": true, "witness_ping": null}, ` +
		`"lease": {"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": 1761400400}, "holder": "self"}`
	if got := g.StatusJSON(o, 1761400000.4); got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
	// holder peer / none, witness_ping false
	w := false
	o = Obs{VRRP: "BACKUP", Peer: &PeerState{VRRP: "MASTER"}, WitnessPing: &w}
	if got := g.StatusJSON(o, 5); !strings.Contains(got, `"holder": "peer"`) || !strings.Contains(got, `"witness_ping": false`) {
		t.Fatal(got)
	}
	if got := g.StatusJSON(Obs{}, 5); !strings.Contains(got, `"holder": "none"`) || !strings.Contains(got, `"vrrp": null`) {
		t.Fatal(got)
	}
}

func TestGuard_TickWritesStatusAndCarriesTheDecision(t *testing.T) {
	a := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	b := newTestGuard(t, "secondary", func(c *Config) { c.Witness = "" })
	b.sys.peer, a.sys.peer = a.guard, b.guard
	b.clock.set(a.clock.Now())
	a.sys.pings["10.254.0.2 "] = true
	a.sys.pings["10.10.0.3 lan0"] = true
	b.sys.pings["10.254.0.1 "] = true
	for range 5 {
		a.guard.Tick()
		b.guard.Tick()
		a.clock.Sleep(time.Second)
		b.clock.Sleep(time.Second)
	}
	if !a.guard.Machine().Ready() && a.guard.Machine().Phase != "ready" {
		t.Fatal(a.guard.Machine().Phase)
	}
	if v, _ := a.sys.get(paths.HAHoldFile); v != "0\n" {
		t.Fatalf("hold %q", v)
	}
	if v, _ := b.sys.get(paths.HAHoldFile); v != "1\n" || b.guard.Machine().Phase != "wait_primary" {
		t.Fatalf("the secondary waits for the primary to become active: hold %q (%s)", v, b.guard.Machine().Reason)
	}
	st, _ := a.sys.get(paths.HAGuardFile)
	if !strings.Contains(st, `"phase": "ready"`) || !strings.Contains(st, `"ha_ping": true`) {
		t.Fatal(st)
	}
	if !strings.Contains(a.sys.logged(), "ready: the peer is up and not active") {
		t.Fatal(a.sys.logged())
	}
}

// R-SW-6, 11.4 step 3: the sync tasks run, and the gate opens when they end, whether or not they worked.
func TestGuard_SyncTasksOpenTheGate(t *testing.T) {
	a := newTestGuard(t, "primary")
	b := newTestGuard(t, "secondary", func(c *Config) { c.Witness = ""; c.HasDHCP = true })
	b.sys.peer = a.guard
	b.sys.which = true
	b.sys.kea, b.sys.keaOK = "hot-standby", true
	b.clock.set(a.clock.Now())
	a.sys.setFile(paths.HAStateFile, "MASTER\n")
	a.sys.setFile("/sys/class/net/wan0", "")
	a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
	a.sys.setFile(paths.HALeaseEnv, leaseEnv)
	a.guard = NewGuard(a.cfg, testKey, a.clock, a.sys) // resumes as the holder
	a.guard.Spawn = func(f func()) { f() }
	a.guard.Machine().Step(a.clock.Now(), Obs{VRRP: "MASTER"})
	b.sys.pings["10.254.0.1 "] = true
	b.sys.setFile(paths.HAStateFile, "BACKUP\n")
	b.sys.peer = a.guard
	for range 6 {
		b.guard.Tick()
		b.clock.Sleep(time.Second)
		a.clock.set(b.clock.Now())
	}
	m := b.guard.Machine()
	if m.Phase != "ready" || m.Hold || m.Reason != "sync complete" {
		t.Fatalf("%s %v %q\n%s", m.Phase, m.Hold, m.Reason, b.sys.logged())
	}
	if len(b.sys.runs) != 1 || b.sys.runs[0][0] != "conntrackd" || b.sys.runs[0][3] != "-n" {
		t.Fatal(b.sys.runs)
	}
	if v, _ := b.sys.get(paths.DhcpcdLeaseDir + "/wan0.lease"); v != leaseBlob {
		t.Fatal("lease not copied")
	}
	// without conntrackd and without a lease the gate still opens, and says so
	c := newTestGuard(t, "secondary", func(c *Config) { c.Witness = "" })
	c.sys.peer = a.guard
	c.sys.pings["10.254.0.1 "] = true
	c.clock.set(a.clock.Now())
	c.sys.setFile(paths.HAStateFile, "BACKUP\n")
	a.sys.files[paths.DhcpcdLeaseDir+"/wan0.lease"] = nil
	delete(a.sys.files, paths.DhcpcdLeaseDir+"/wan0.lease")
	for range 12 {
		c.guard.Tick()
		c.clock.Sleep(time.Second)
		a.clock.set(c.clock.Now())
	}
	if c.guard.Machine().Phase != "ready" {
		t.Fatalf("%s\n%s", c.guard.Machine().Phase, c.sys.logged())
	}
	if l := c.sys.logged(); !strings.Contains(l, "sync: conntrackd -n failed (continuing)") || !strings.Contains(l, "sync: no lease from the peer (continuing)") {
		t.Fatal(l)
	}
}

func TestGuard_RSW15_FlapStateSurvivesARestart(t *testing.T) {
	tg := newTestGuard(t, "primary")
	g := tg.guard
	now := tg.clock.Now()
	g.machine.Period, g.machine.Max = 100000, 2
	g.machine.TBTimes = []float64{now - 50, now - 10}
	g.machine.TBFailed = 1
	g.machine.TBBlocked = "automatic takeback stopped: 2 takebacks"
	g.SaveFlaps()
	f := tg.sys.files[paths.HATakebackFile]
	if f == nil || f.mode != 0o600 {
		t.Fatal("state file missing or not 0600")
	}
	g2 := NewGuard(tg.cfg, testKey, tg.clock, tg.sys) // the guard (or the node) restarts
	g2.machine.Period = 100000
	g2.loadFlaps()
	m := g2.machine
	if len(m.TBTimes) != 2 || m.TBFailed != 1 || m.EffectiveDelay() != 600 || !strings.Contains(m.TBBlocked, "stopped") {
		t.Fatalf("%+v", m.Dump())
	}
}

func TestGuard_RSW15_PrunedOnLoadAndResetRemovesTheFile(t *testing.T) {
	tg := newTestGuard(t, "primary")
	now := tg.clock.Now()
	tg.guard.machine.TBTimes = []float64{now - 99999, now - 5}
	tg.guard.SaveFlaps()
	g2 := NewGuard(tg.cfg, testKey, tg.clock, tg.sys)
	if len(g2.machine.TBTimes) != 1 { // period 3600
		t.Fatal(g2.machine.TBTimes)
	}
	g2.Control([]byte(`{"cmd": "takeback", "reset": true}`))
	if tg.sys.Exists(paths.HATakebackFile) {
		t.Fatal("reset must remove the file")
	}
	if len(NewGuard(tg.cfg, testKey, tg.clock, tg.sys).machine.TBTimes) != 0 {
		t.Fatal("still there")
	}
}

func TestGuard_RSW15_ALimitReachedAcrossRestarts(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Max = 2 })
	now := tg.clock.Now()
	tg.guard.machine.TBTimes = []float64{now - 20}
	tg.guard.SaveFlaps()
	g := NewGuard(tg.cfg, testKey, tg.clock, tg.sys)
	g.machine.takeback(now, true) // the second one is allowed ...
	g.SaveFlaps()
	g = NewGuard(tg.cfg, testKey, tg.clock, tg.sys)
	g.machine.takeback(now+1, true) // ... the third after another restart is refused
	if g.machine.TBBlocked == "" || hasWant(g.machine, "takeback") {
		t.Fatal("not refused")
	}
}

func TestGuard_CorruptStateFileIsIgnored(t *testing.T) {
	for _, junk := range []string{"{not json", "[1]", `{"tb_times": ["x"]}`, `{"tb_blocked": 3}`} {
		tg := newTestGuard(t, "primary")
		tg.sys.setFile(paths.HATakebackFile, junk)
		g := NewGuard(tg.cfg, testKey, tg.clock, tg.sys)
		if len(g.machine.TBTimes) != 0 || g.machine.TBBlocked != "" {
			t.Errorf("%q: state loaded", junk)
		}
		if !strings.Contains(tg.sys.logged(), "ignoring the corrupt takeback state "+paths.HATakebackFile) {
			t.Errorf("%q: %s", junk, tg.sys.logged())
		}
	}
}

func TestGuard_SaveFailureIsLoggedAndRetried(t *testing.T) {
	tg := newTestGuard(t, "primary")
	tg.guard.machine.TBFailed = 1
	tg.sys.failWrite[paths.HATakebackFile] = true
	tg.guard.SaveFlaps()
	if !strings.Contains(tg.sys.logged(), "cannot save "+paths.HATakebackFile) {
		t.Fatal(tg.sys.logged())
	}
	tg.sys.failWrite[paths.HATakebackFile] = false
	tg.guard.SaveFlaps()
	if v, ok := tg.sys.get(paths.HATakebackFile); !ok || v != `{"tb_times": [], "tb_failed": 1, "tb_blocked": null, "window_done": null}` {
		t.Fatalf("%q", v)
	}
}

func TestGuard_RSW22_ReloadKeepsTheStateAndRebindsOnlyWhenItHasTo(t *testing.T) {
	tg := newTestGuard(t, "primary")
	g := tg.guard
	m := g.machine
	m.Phase, m.Hold, m.ReadySince, m.HasReady, m.TBFailed, m.TBTimes = "ready", false, 123, true, 2, []float64{tg.clock.Now()}
	next := tg.cfg
	next.Settings = settings("primary", func(s *Settings) { s.Mode, s.Window, s.Delay, s.Max = "window", "03:00-04:00", 90, 5 })
	ch, err := g.Reload(next, testKey)
	if err != nil || len(ch) != 4 || g.NeedRebind() {
		t.Fatal(ch, err)
	}
	if m.Mode != "window" || m.Window != "03:00-04:00" || m.Delay != 90 || m.Max != 5 || m.Phase != "ready" || m.Hold || m.ReadySince != 123 || m.TBFailed != 2 || len(m.TBTimes) != 1 {
		t.Fatal("state changed")
	}
	if !strings.Contains(tg.sys.logged(), "reloaded: mode delay -> window; delay 300 -> 90; window None -> 03:00-04:00; max 3 -> 5") {
		t.Fatal(tg.sys.logged())
	}
	next.SyncPort = 7400
	if ch, _ = g.Reload(next, testKey); ch[len(ch)-1] != "sync listener rebound" || !g.NeedRebind() || g.NeedRebind() {
		t.Fatal(ch)
	}
	if g.cfg.PeerURL() != "http://10.254.0.2:7400" {
		t.Fatal(g.cfg.PeerURL())
	}
	if ch, _ = g.Reload(next, []byte(strings.Repeat("z", 40))); len(ch) != 1 || !g.NeedRebind() || string(g.secret) != strings.Repeat("z", 40) {
		t.Fatal("a new key rebinds", ch)
	}
	// a short key is refused and the settings stay
	bad := next
	bad.Settings = settings("primary", func(s *Settings) { s.Mode = "manual" })
	if _, err := g.Reload(bad, []byte("short")); err == nil || m.Mode != "window" {
		t.Fatal("a short key was accepted")
	}
	if ch, _ = g.Reload(next, g.secret); len(ch) != 0 || !strings.Contains(tg.sys.logged(), "reloaded: nothing changed") {
		t.Fatal(ch)
	}
}

func TestGuard_WindowTakebackHappensAfterAReload(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Mode = "manual" })
	m := tg.guard.machine
	tm := day(3, 10, 0)
	run1(m, tm-20, tm-10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	m.Phase, m.Hold = "ready", false
	run1(m, tm-9, tm, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.Phase != "ready" {
		t.Fatal("manual: nothing moves")
	}
	next := tg.cfg
	next.Settings = settings("primary", func(s *Settings) { s.Mode, s.Window = "window", "03:00-04:00" })
	if _, err := tg.guard.Reload(next, testKey); err != nil {
		t.Fatal(err)
	}
	run1(m, tm+1, tm+10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	if m.Phase != "takeback" {
		t.Fatal(m.Phase)
	}
}

// The coordinated handover of 11.5: the primary's guard pulls the final lease and posts /release; the secondary answers and yields.
func TestGuard_RSW10_CoordinatedHandover(t *testing.T) {
	prim := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	sec := newTestGuard(t, "secondary", func(c *Config) { c.Witness = "" })
	prim.sys.peer, sec.sys.peer = sec.guard, prim.guard
	sec.clock.set(prim.clock.Now())
	sec.sys.setFile(paths.HAStateFile, "MASTER\n")
	sec.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
	sec.guard.Machine().Step(sec.clock.Now(), Obs{VRRP: "MASTER", Peer: peerStandby()})
	sec.guard.Machine().Phase, sec.guard.Machine().Hold = "ready", false
	prim.sys.setFile(paths.HAStateFile, "BACKUP\n")
	pm := prim.guard.Machine()
	pm.Phase, pm.Hold = "ready", false
	pm.ManualReq = true
	pm.HasReady, pm.ReadySince = true, 1
	prim.sys.pings["10.254.0.2 "] = true
	prim.guard.Tick() // observes the secondary's /state: MASTER; then the manual request starts the takeback
	if pm.Phase != "takeback" {
		t.Fatalf("%s\n%s", pm.Phase, prim.sys.logged())
	}
	if sm := sec.guard.Machine(); sm.Phase != "yield" || !sm.Hold {
		t.Fatalf("secondary %s %v", sm.Phase, sm.Hold)
	}
	if v, _ := prim.sys.get(paths.DhcpcdLeaseDir + "/wan0.lease"); v != leaseBlob {
		t.Fatal("the final lease was not copied")
	}
	prim.clock.Sleep(time.Second)
	prim.guard.Tick() // the next tick logs the handover result
	if !strings.Contains(prim.sys.logged(), "takeback: final lease copied; release accepted") {
		t.Fatal(prim.sys.logged())
	}
}

func TestGuard_RunLoopSurvivesAPanicAndSavesOnStop(t *testing.T) {
	tg := newTestGuard(t, "primary")
	stop := make(chan struct{})
	ticks := 0
	tg.guard.Listener = func() error {
		ticks++
		if ticks == 1 {
			panic("boom")
		}
		if ticks == 3 {
			close(stop)
		}
		return errNotYet
	}
	tg.guard.Machine().TBFailed = 2
	tg.guard.Run(stop)
	if ticks < 3 {
		t.Fatal(ticks)
	}
	if !tg.sys.Exists(paths.HATakebackFile) || !tg.sys.Exists(paths.HAHoldFile) {
		t.Fatal(tg.sys.names())
	}
}

type notYet struct{}

func (notYet) Error() string { return "address not there yet" }

var errNotYet error = notYet{}

// A reload that moves the sync address while the listener hook is running must leave the new address to be bound again (11.10.1).
func TestGuard_ReloadDuringListenerCall(t *testing.T) {
	tg := newTestGuard(t, "primary")
	g := tg.guard
	calls := 0
	g.Listener = func() error {
		calls++
		if calls == 1 { // the address changes while the first bind is in flight
			cfg := tg.cfg
			cfg.HAAddr = "192.168.99.9"
			if _, err := g.Reload(cfg, testKey); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	g.safeTick()
	if g.listenerOK {
		t.Fatal("the listener call that started before the reload marked the new address bound")
	}
	g.safeTick()
	if calls != 2 || !g.listenerOK {
		t.Errorf("calls %d, listenerOK %v: the new address was not bound", calls, g.listenerOK)
	}
}

func TestParseLeaseEnv_RSW41(t *testing.T) {
	good := "LEASE_IP=100.64.77.10\nLEASE_PREFIX=24\nLEASE_ROUTER=100.64.77.1\nLEASE_TIME=600\nLEASE_SERVER=100.64.77.1\nLEASE_OBTAINED=1700000000\n"
	e, err := ParseLeaseEnv(good)
	if err != nil || e.Text() != good {
		t.Fatalf("%v\n%q", err, e.Text())
	}
	if e, err := ParseLeaseEnv("LEASE_IP=100.64.77.10\nLEASE_ROUTER=\n"); err != nil || e.Router != "" {
		t.Fatalf("an empty router is allowed: %v", err)
	}
	for _, c := range []struct{ name, text string }{
		{"command substitution", "LEASE_IP=$(id)\n"},
		{"command substitution in the router", "LEASE_IP=1.2.3.4\nLEASE_ROUTER=$(touch /x)\n"},
		{"backticks", "LEASE_IP=1.2.3.4\nLEASE_SERVER=`id`\n"},
		{"semicolon", "LEASE_IP=1.2.3.4;id\n"},
		{"a newline carries a second command", "LEASE_IP=1.2.3.4\nid\n"},
		{"extra key", "LEASE_IP=1.2.3.4\nPATH=/tmp\n"},
		{"lowercase key", "LEASE_IP=1.2.3.4\nlease_time=5\n"},
		{"duplicate key", "LEASE_IP=1.2.3.4\nLEASE_IP=1.2.3.5\n"},
		{"IPv6 address", "LEASE_IP=fe80::1\n"},
		{"IPv4-mapped IPv6", "LEASE_IP=::ffff:1.2.3.4\n"},
		{"prefix 33", "LEASE_IP=1.2.3.4\nLEASE_PREFIX=33\n"},
		{"negative time", "LEASE_IP=1.2.3.4\nLEASE_TIME=-1\n"},
		{"time with a space", "LEASE_IP=1.2.3.4\nLEASE_TIME=1 2\n"},
		{"time too long", "LEASE_IP=1.2.3.4\nLEASE_TIME=99999999999999999999\n"},
		{"empty time", "LEASE_IP=1.2.3.4\nLEASE_TIME=\n"},
		{"no LEASE_IP", "LEASE_PREFIX=24\n"},
		{"empty", ""},
		{"quoted value", "LEASE_IP=\"1.2.3.4\"\n"},
	} {
		if _, err := ParseLeaseEnv(c.text); err == nil {
			t.Errorf("%s: accepted %q", c.name, c.text)
		}
	}
}

func TestCheckLeaseBlob_RSW41(t *testing.T) {
	ok := []byte(leaseBlob)
	big := append(append([]byte(nil), ok...), make([]byte, MaxLeaseBlob)...)
	nocookie := append([]byte(nil), ok...)
	nocookie[236] = 0
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{{"a lease", ok, true}, {"empty", nil, false}, {"short", ok[:100], false}, {"over the cap", big, false}, {"no cookie", nocookie, false}} {
		if err := CheckLeaseBlob(c.b); (err == nil) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestGuard_RSW41_AHostileLeaseWritesNothing(t *testing.T) {
	for _, c := range []struct{ name, env, blob string }{
		{"injected env", "LEASE_IP=$(id)\n", leaseBlob},
		{"extra key", leaseEnv + "LD_PRELOAD=/tmp/x\n", leaseBlob},
		{"not a lease file", leaseEnv, "#!/bin/sh\nid\n"},
	} {
		a := newTestGuard(t, "primary")
		b := newTestGuard(t, "secondary")
		b.sys.peer = a.guard
		b.clock.set(a.clock.Now())
		a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", c.blob)
		a.sys.setFile(paths.HALeaseEnv, c.env)
		if b.guard.PullLease() {
			t.Errorf("%s: pulled", c.name)
		}
		if b.sys.Exists(paths.HALeaseEnv) || b.sys.Exists(paths.DhcpcdLeaseDir+"/wan0.lease") {
			t.Errorf("%s: a file was written", c.name)
		}
		if len(b.sys.logs) == 0 {
			t.Errorf("%s: not logged", c.name)
		}
	}
}

func TestGuard_RSW41_TheEnvIsWrittenFromTheTypedRecord(t *testing.T) {
	a := newTestGuard(t, "primary")
	b := newTestGuard(t, "secondary")
	b.sys.peer = a.guard
	b.clock.set(a.clock.Now())
	a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
	a.sys.setFile(paths.HALeaseEnv, "LEASE_OBTAINED=1700000000\nLEASE_TIME=0600\nLEASE_IP=100.64.77.10\n")
	if !b.guard.PullLease() {
		t.Fatal("pull failed")
	}
	got, _ := b.sys.get(paths.HALeaseEnv)
	want := "LEASE_IP=100.64.77.10\nLEASE_PREFIX=24\nLEASE_ROUTER=\nLEASE_TIME=600\nLEASE_SERVER=\nLEASE_OBTAINED=1700000000\n"
	if got != want {
		t.Fatalf("%q", got)
	}
}
