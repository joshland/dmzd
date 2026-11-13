// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-HA-33: a VIP pair has no shared WAN address, so its guard follows no lease: the sync gate ends without a pull, writes no lease file and logs no
// "no lease" complaint, while a shared-WAN guard (the default Config) still copies the active node's lease.
func TestGuard_RHA33_VipPairPullsNoLease(t *testing.T) {
	for _, c := range []struct {
		name    string
		noLease bool
	}{{"vip pair", true}, {"shared wan", false}} {
		a := newTestGuard(t, "primary")
		b := newTestGuard(t, "secondary", func(c2 *Config) { c2.NoLease = c.noLease })
		b.sys.peer = a.guard
		b.clock.set(a.clock.Now())
		a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
		a.sys.setFile(paths.HALeaseEnv, leaseEnv)
		b.guard.syncStart()
		_, pulled := b.sys.get(paths.DhcpcdLeaseDir + "/wan0.lease")
		if pulled == c.noLease {
			t.Errorf("%s: lease pulled %v", c.name, pulled)
		}
		if !b.guard.flagsLease || !b.guard.flagsCT {
			t.Errorf("%s: the sync gate did not finish", c.name)
		}
		if strings.Contains(b.sys.logged()+strings.Join(b.guard.machine.Events, "\n"), "no lease from the peer") {
			t.Errorf("%s: a complaint about a lease that is not wanted", c.name)
		}
	}
}

// vipGuard is a guard configured as a VIP pair's: mode manual, no witness, no peer LAN address, no lease (R-HA-33).
func vipGuard(t *testing.T) *testGuard {
	t.Helper()
	return newTestGuard(t, "primary", func(c *Config) {
		c.Settings = Settings{Role: "primary", Mode: "manual"}
		c.Witness, c.PeerLAN, c.NoLease = "", "", true
	})
}

func (tg *testGuard) setHALink(up bool) {
	tg.sys.mu.Lock()
	tg.sys.pings["10.254.0.2 "] = up
	tg.sys.mu.Unlock()
}

// R-HA-25, R-HA-33: the path dampers run in a VIP pair's guard: the HA link is the pair's one native path, a flapping link is held not-up for the machine
// (raw state still reported), AL-HA-25 is raised, and a real down is acted on at once.
func TestVipGuard_RHA25_TheHALinkIsDamped(t *testing.T) {
	tg := vipGuard(t)
	tg.setHALink(true)
	tg.tick()
	if p := tg.dampPath(t, "ha_link"); p["damped"] != true || p["class"] != "ha_link" {
		t.Fatalf("%v", p)
	}
	for i := 0; i < 3; i++ {
		tg.setHALink(false)
		tg.tick()
		tg.tick()
		tg.setHALink(true)
		tg.tick()
		tg.tick()
	}
	p := tg.dampPath(t, "ha_link")
	if p["raw"] != true || p["damped"] != false || p["flapping"] != true {
		t.Fatalf("a flapping HA link is held: %v", p)
	}
	if o := tg.guard.Machine().Obs; o.HAPing || o.haUp() {
		t.Fatalf("the machine saw a suppressed link as up: %+v", o)
	}
	if !strings.Contains(tg.alarms(t), `"id":"AL-HA-25"`) {
		t.Errorf("no AL-HA-25: %s", tg.alarms(t))
	}
	if _, ok := tg.dampPathMaybe("peer_lan"); ok && tg.cfg.PeerLAN == "" {
		t.Error("a LAN path without ha.peer_lan")
	}
}

func (tg *testGuard) dampPathMaybe(name string) (map[string]any, bool) {
	raw, _ := tg.sys.get(paths.HAGuardFile)
	var j map[string]any
	if json.Unmarshal([]byte(raw), &j) != nil {
		return nil, false
	}
	d, _ := j["damping"].(map[string]any)
	ps, _ := d["paths"].([]any)
	for _, p := range ps {
		if m := p.(map[string]any); m["path"] == name {
			return m, true
		}
	}
	return nil, false
}

// R-HA-30, R-HA-33: the role-change limiter counts the VIP pair's role changes (keepalived's state entering or leaving MASTER), trips at the Nth, lists
// AL-HA-30 and keeps the counter in its state file.
func TestVipGuard_RHA30_RoleChangesAreCounted(t *testing.T) {
	tg := vipGuard(t)
	tg.setHALink(true)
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
	}
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-30 raised: 4 role changes") || !strings.Contains(tg.alarms(t), `"id":"AL-HA-30"`) {
		t.Fatalf("%s\n%s", tg.sys.logged(), tg.alarms(t))
	}
	if _, ok := tg.sys.get(paths.HARoleRateFile); !ok {
		t.Error("the counter is not saved")
	}
}
