// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// pingers set what the fake machine answers: the HA link (10.254.0.2) and the peer's LAN address.
func (tg *testGuard) setPaths(ha, lan bool) {
	tg.sys.mu.Lock()
	tg.sys.pings["10.254.0.2 "], tg.sys.pings["10.10.0.3 lan0"] = ha, lan
	tg.sys.mu.Unlock()
}

// tick runs one guard turn and moves the fake clock by one second.
func (tg *testGuard) tick() {
	tg.guard.Tick()
	tg.clock.Sleep(time.Second)
}

func (tg *testGuard) status(t *testing.T) map[string]any {
	t.Helper()
	raw, ok := tg.sys.get(paths.HAGuardFile)
	if !ok {
		t.Fatal("no status file")
	}
	var j map[string]any
	if err := json.Unmarshal([]byte(raw), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

func (tg *testGuard) dampPath(t *testing.T, name string) map[string]any {
	t.Helper()
	d, _ := tg.status(t)["damping"].(map[string]any)
	for _, p := range d["paths"].([]any) {
		if m := p.(map[string]any); m["path"] == name {
			return m
		}
	}
	t.Fatalf("no damping path %q in %v", name, d)
	return nil
}

func (tg *testGuard) alarms(t *testing.T) string {
	d, _ := tg.status(t)["damping"].(map[string]any)
	b, _ := json.Marshal(d["alarms"])
	return string(b)
}

// flap does a 2 s down, 2 s up cycle of both paths, n times.
func (tg *testGuard) flap(n int) {
	for i := 0; i < n; i++ {
		tg.setPaths(false, false)
		tg.tick()
		tg.tick()
		tg.setPaths(true, true)
		tg.tick()
		tg.tick()
	}
}

// TestFlapDamping_RHA25_StatusReportsRawAndDamped: the status file carries both states of every path, with penalty, flaps and time to reuse.
func TestFlapDamping_RHA25_StatusReportsRawAndDamped(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.tick()
	p := tg.dampPath(t, "ha_link")
	if p["raw"] != true || p["damped"] != true || p["flapping"] != false || p["flaps"] != float64(0) || p["class"] != "ha_link" {
		t.Fatalf("a path first seen up is trusted at once: %v", p)
	}
	tg.flap(3)
	p = tg.dampPath(t, "ha_link")
	if p["raw"] != true || p["damped"] != false || p["flapping"] != true || p["flaps"] != float64(3) || p["penalty"].(float64) < 2000-1e-9 || p["time_to_reuse"].(float64) <= 0 {
		t.Fatalf("three drops 4 s apart suppress the path while it is raw up: %v", p)
	}
}

// TestFlapDamping_RHA25_AlarmRaisedAndCleared: AL-HA-25 for the path appears in the log and in the status while it is held, and clears after reuse.
func TestFlapDamping_RHA25_AlarmRaisedAndCleared(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.tick()
	tg.flap(3)
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-25 raised: ha_link is flapping") || !strings.Contains(tg.alarms(t), `"id":"AL-HA-25","subject":"ha_link"`) {
		t.Fatalf("%s\n%s", tg.sys.logged(), tg.alarms(t))
	}
	for i := 0; i < 130 && !strings.Contains(tg.sys.logged(), "alarm AL-HA-25 cleared: ha_link"); i++ {
		tg.tick()
	}
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-25 cleared: ha_link is stable again") || strings.Contains(tg.alarms(t), "ha_link") {
		t.Fatalf("not cleared: %s\n%s", tg.sys.logged(), tg.alarms(t))
	}
	if p := tg.dampPath(t, "ha_link"); p["damped"] != true {
		t.Fatalf("released path is trusted: %v", p)
	}
}

// TestFlapDamping_RHA25_MachineReadsDampedState: while a path is suppressed the machine sees it down although the raw state is up; the raw state is
// still what the status reports.
func TestFlapDamping_RHA25_MachineReadsDampedState(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.tick()
	tg.flap(3)
	// raw up now; the damper holds it
	if o := tg.guard.Machine().Obs; o.HAPing || o.LANPing {
		t.Fatalf("the machine saw a suppressed path as up: %+v", o)
	}
	if p := tg.dampPath(t, "peer_lan"); p["raw"] != true || p["damped"] != false {
		t.Fatalf("%v", p)
	}
}

// TestFlapDamping_RHA25_DownIsNeverDelayed: a path that was trusted is down for the machine in the tick it dropped.
func TestFlapDamping_RHA25_DownIsNeverDelayed(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.tick()
	tg.setPaths(false, false)
	tg.guard.Tick()
	if o := tg.guard.Machine().Obs; o.HAPing || o.LANPing || o.haUp() {
		t.Fatalf("a real down was delayed: %+v", o)
	}
}

// TestFlapDamping_RHA25_HoldUpBeforeTrust: a path that comes back after a real down counts only after the hold-up.
func TestFlapDamping_RHA25_HoldUpBeforeTrust(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.tick()
	tg.setPaths(false, true)
	tg.tick()
	tg.setPaths(true, true)
	tg.tick() // raw up since this tick, hold-up of the ha_link class is 5 s
	if tg.guard.Machine().Obs.HAPing {
		t.Fatal("trusted before its hold-up")
	}
	for i := 0; i < 5; i++ {
		tg.tick()
	}
	if !tg.guard.Machine().Obs.HAPing {
		t.Fatal("still not trusted after its hold-up")
	}
}

// TestFailSafe_RHA25_NoPromoteWhenEveryPathIsSuppressed: with every path flapping the node keeps its phase and role instead of reading "the peer is
// silent on both paths" and releasing; it alarms for all paths, and decides again when a path is trusted.
func TestFailSafe_RHA25_NoPromoteWhenEveryPathIsSuppressed(t *testing.T) {
	tg := newTestGuard(t, "secondary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.tick()
	tg.flap(3) // both paths suppressed, raw up
	// the real downs of the flap were acted on (suppression only delays up); now the node waits for the primary, raw up but untrusted
	m := tg.guard.Machine()
	m.Phase, m.Hold, m.TPhase, m.Reason = PhaseWaitPrimary, true, tg.clock.Now(), "waiting for the primary to become active"
	tg.tick()
	tg.tick()
	if m.Phase != PhaseWaitPrimary || !m.Hold {
		t.Fatalf("the node left its role on suppressed data: %s hold=%v (%s)", m.Phase, m.Hold, m.Reason)
	}
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-25 raised: no heartbeat path is trusted") || !strings.Contains(tg.alarms(t), `"subject":"all paths"`) {
		t.Fatalf("%s\n%s", tg.sys.logged(), tg.alarms(t))
	}
	if d, _ := tg.status(t)["damping"].(map[string]any); d["fail_safe"] != true {
		t.Fatal("fail_safe not reported")
	}
	// a plainly dead peer (raw down everywhere, no suppression pending) is the guard's own rules again
	tg2 := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg2.setPaths(false, false)
	for i := 0; i < 5; i++ {
		tg2.tick()
	}
	if m2 := tg2.guard.Machine(); m2.Phase != PhaseReady || m2.Hold {
		t.Fatalf("a dead peer must still release the node: %s hold=%v", m2.Phase, m2.Hold)
	}
}

// TestRoleRate_RHA30_GuardTripsAlarmsAndPersists: four role changes in ten minutes trip the limiter, raise AL-HA-30, write the counter, and a
// restarted guard still has it.
func TestRoleRate_RHA30_GuardTripsAlarmsAndPersists(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	tg.sys.setFile(paths.HAStateFile, "BACKUP\n")
	tg.guard.prevVRRP = "BACKUP"
	tg.tick()
	for i := 0; i < 4; i++ {
		v := "MASTER"
		if i%2 == 1 {
			v = "BACKUP"
		}
		tg.sys.setFile(paths.HAStateFile, v+"\n")
		tg.tick()
		if i < 3 && strings.Contains(tg.sys.logged(), "AL-HA-30 raised") {
			t.Fatalf("tripped at change %d", i+1)
		}
	}
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-30 raised: 4 role changes") || !strings.Contains(tg.alarms(t), `"id":"AL-HA-30"`) {
		t.Fatalf("%s\n%s", tg.sys.logged(), tg.alarms(t))
	}
	if !tg.guard.Machine().NoInitiate {
		t.Fatal("the machine may still initiate while tripped")
	}
	if _, ok := tg.sys.get(paths.HARoleRateFile); !ok {
		t.Fatal("counter not saved")
	}
	// a restarted guard (same files) is still tripped, and its own start is not a role change
	g2 := NewGuard(tg.cfg, testKey, tg.clock, tg.sys)
	g2.Spawn = func(f func()) { f() }
	g2.Tick()
	if !g2.Machine().NoInitiate {
		t.Fatal("the counter did not survive a restart")
	}
}

// TestRoleRate_RHA30_CooldownClearsAndOperatorResets: the alarm clears when the cool-down ends, and `rate-reset` (the control command) clears it and
// removes the counter at once.
func TestRoleRate_RHA30_CooldownClearsAndOperatorResets(t *testing.T) {
	trip := func(tg *testGuard) {
		tg.setPaths(true, true)
		tg.sys.setFile(paths.HAStateFile, "BACKUP\n")
		tg.guard.prevVRRP = "BACKUP"
		for i := 0; i < 4; i++ {
			v := []string{"MASTER", "BACKUP"}[i%2]
			tg.sys.setFile(paths.HAStateFile, v+"\n")
			tg.tick()
		}
		if !tg.guard.Machine().NoInitiate {
			t.Fatal("not tripped")
		}
	}
	a := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	trip(a)
	a.clock.Sleep(31 * time.Minute)
	a.setPaths(true, true)
	a.guard.Tick()
	if a.guard.Machine().NoInitiate || !strings.Contains(a.sys.logged(), "alarm AL-HA-30 cleared: the cool-down ended") {
		t.Fatalf("cool-down: %s", a.sys.logged())
	}
	b := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	trip(b)
	got := string(b.guard.Control([]byte(`{"cmd":"ratelimit","reset":true}`)))
	if !strings.HasPrefix(got, `{"ok": true`) {
		t.Fatal(got)
	}
	b.tick()
	if b.guard.Machine().NoInitiate || !strings.Contains(b.sys.logged(), "alarm AL-HA-30 cleared: reset by the operator") {
		t.Fatalf("reset: %s", b.sys.logged())
	}
	if _, ok := b.sys.get(paths.HARoleRateFile); ok {
		t.Fatal("counter file stays after the reset")
	}
	if got := string(b.guard.Control([]byte(`{"cmd":"ratelimit"}`))); !strings.HasPrefix(got, `{"ok": false`) {
		t.Fatal("ratelimit without an action must refuse: " + got)
	}
}

// TestRoleRate_RHA30_TrippedBlocksAutomaticTakebackOnly: automatic takeback does not start while tripped; the operator's takeback does.
func TestRoleRate_RHA30_TrippedBlocksAutomaticTakebackOnly(t *testing.T) {
	setup := func() *Machine {
		m := mk("primary", func(s *Settings) { s.Delay = 10 })
		m.Phase, m.Hold = PhaseReady, false
		m.ReadySince, m.HasReady = 0, true
		m.PrevVRRP = "BACKUP"
		return m
	}
	o := Obs{VRRP: "BACKUP", Peer: peerActive(), HAPing: true, LANPing: true}
	m := setup()
	m.NoInitiate = true
	m.Step(100, o)
	if m.Phase != PhaseReady || len(m.Want) != 0 {
		t.Fatalf("automatic takeback started while tripped: %s %v", m.Phase, m.Want)
	}
	m = setup()
	m.Step(100, o)
	if m.Phase != PhaseTakeback {
		t.Fatalf("control: without the limiter the takeback starts, got %s", m.Phase)
	}
	m = setup()
	m.NoInitiate = true
	m.Step(100, o)
	if ok, _ := m.TakebackCmd(100); !ok {
		t.Fatal("the operator's takeback was refused")
	}
	m.Step(101, o)
	if m.Phase != PhaseTakeback {
		t.Fatalf("the operator's takeback did not run: %s", m.Phase)
	}
}

// TestFailSafe_RHA25_MachineKeepsPhase: FailSafe makes Step a no-op for the tick.
func TestFailSafe_RHA25_MachineKeepsPhase(t *testing.T) {
	m := mk("secondary")
	m.Phase, m.Hold = PhaseWaitPrimary, true
	m.FailSafe = true
	m.Step(1000, Obs{}) // would be "dead" and release
	if m.Phase != PhaseWaitPrimary || !m.Hold {
		t.Fatalf("%s hold=%v", m.Phase, m.Hold)
	}
	m.FailSafe = false
	m.Step(1000, Obs{})
	if m.Phase == PhaseWaitPrimary {
		t.Fatal("control: without the fail-safe the machine decides")
	}
}

func TestDampConfig_RHA25_ValidateAndDefaults(t *testing.T) {
	if err := DefaultDamping().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := DefaultDamping()
	p := bad.Classes[damp.ClassWAN]
	p.Suppress = p.Reuse
	bad.Classes[damp.ClassWAN] = p
	if _, err := bad.effective(); err == nil {
		t.Fatal("a set that cannot work was accepted")
	}
	if c, err := (&DampConfig{}).effective(); err != nil || c.Limiter != damp.DefaultLimiter() {
		t.Fatalf("zero value is the defaults: %v %+v", err, c)
	}
	tg := newTestGuard(t, "primary", func(c *Config) { c.Damping = &bad })
	if !strings.Contains(tg.sys.logged(), "the damping settings are refused, the defaults apply") {
		t.Fatal(tg.sys.logged())
	}
	if _, err := tg.guard.Reload(tg.cfg, testKey); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tg.sys.logged(), "reload: the damping settings are refused") {
		t.Fatal(tg.sys.logged())
	}
}

// TestFlapDamping_RHA25_LLPathsAreDampedPerPath: a flapping link-local heartbeat path is its own damper and the machine sees it down.
func TestFlapDamping_RHA25_LLPathsAreDampedPerPath(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	up := true
	tg.guard.LLProbe = func() []LLState { return []LLState{{Iface: "ha0", Up: up, LastSeen: 1, PeerLL: "fe80::2"}} }
	tg.setPaths(true, true)
	tg.tick()
	for i := 0; i < 3; i++ {
		up = false
		tg.tick()
		tg.tick()
		up = true
		tg.tick()
		tg.tick()
	}
	if p := tg.dampPath(t, "ll:ha0"); p["flapping"] != true || p["raw"] != true || p["damped"] != false || p["class"] != "heartbeat" {
		t.Fatalf("%v", p)
	}
	if o := tg.guard.Machine().Obs; o.llUp() || o.LL[0].Reason == "" {
		t.Fatalf("the machine saw the suppressed path as up: %+v", o.LL)
	}
	if !strings.Contains(tg.status(t)["ll_paths"].([]any)[0].(map[string]any)["interface"].(string), "ha0") || tg.status(t)["ll_paths"].([]any)[0].(map[string]any)["up"] != true {
		t.Fatal("the raw state of the path must stay the truth in ll_paths")
	}
}

// TestRoleRate_RHA30_OperatorChangesTripAWarning: Q-HA-41. Four role changes that all followed an operator's action still trip the limiter (the limit holds), but
// the alarm says so (`operator`), so the alert is a warning; one automatic change among them keeps it a critical alarm.
func TestRoleRate_RHA30_OperatorChangesTripAWarning(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(i int) bool
		want bool
	}{
		{"all operator", func(int) bool { return true }, true},
		{"one automatic", func(i int) bool { return i != 2 }, false},
		{"none", func(int) bool { return false }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
			tg.setPaths(true, true)
			tg.sys.setFile(paths.HAStateFile, "BACKUP\n")
			tg.guard.prevVRRP = "BACKUP"
			tg.tick()
			for i := 0; i < 4; i++ {
				v := []string{"MASTER", "BACKUP"}[i%2]
				tg.guard.mu.Lock()
				tg.guard.operatorAt = 0
				if tc.op(i) {
					tg.guard.operatorAt = tg.clock.Now()
				}
				tg.guard.mu.Unlock()
				tg.sys.setFile(paths.HAStateFile, v+"\n")
				tg.tick()
			}
			al := tg.alarms(t)
			if !strings.Contains(al, `"id":"AL-HA-30"`) {
				t.Fatalf("the limit must trip whoever caused the changes: %s", al)
			}
			if got := strings.Contains(al, `"operator":true`); got != tc.want {
				t.Errorf("operator flag = %v, want %v: %s", got, tc.want, al)
			}
		})
	}
}
