// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
)

const sealRel = "var/lib/dmz/ha/seal.json"

func TestSeal_RHA52_OnStatusOffAndPersistence(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.user = "alice"
	if rc := e.ctl("seal", "status"); rc != 0 || !strings.Contains(e.out.String(), "seal         off") {
		t.Fatalf("rc %d %q", rc, e.out)
	}
	if rc := e.ctl("seal", "on"); rc != 0 {
		t.Fatalf("on rc %d %s%s", rc, e.out, e.err)
	}
	fi, err := os.Stat(filepath.Join(e.root, sealRel))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("seal file: %v %v", fi, err)
	}
	if s := e.read(sealRel); !strings.Contains(s, `"sealed":true`) || !strings.Contains(s, `"by":"alice"`) || !strings.Contains(s, `"how":"manual"`) {
		t.Errorf("file %q", s)
	}
	// a second process sees it: the state is on disk, not in memory, and it is not in /run (R-HA-52)
	if rc := e.ctl("seal", "status"); rc != 0 || !strings.Contains(e.out.String(), "ON since") || !strings.Contains(e.out.String(), "by alice") || !strings.Contains(e.out.String(), "dmzctl ha seal off") {
		t.Errorf("status %q", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.root, "run/dmz/ha.maint")); err == nil {
		t.Error("seal touched the maintenance flag")
	}
	if rc := e.ctl("seal", "on"); rc != 0 || !strings.Contains(e.out.String(), "already on") {
		t.Errorf("on twice: rc %d %q", rc, e.out)
	}
	if rc := e.ctl("seal", "off", "--yes"); rc != 0 {
		t.Fatalf("off rc %d %s%s", rc, e.out, e.err)
	}
	if sealflag.On(filepath.Join(e.root, sealRel)) {
		t.Error("still sealed after off")
	}
	log := e.read("var/lib/dmz/ha/pair.log")
	if !strings.Contains(log, "seal on (manual, alice)") || !strings.Contains(log, "seal off (manual, alice, --yes)") {
		t.Errorf("pair.log %q", log)
	}
	if rc := e.ctl("seal", "maybe"); rc != 2 {
		t.Errorf("a bad mode: rc %d", rc)
	}
}

func TestSeal_RHA52_OffNeedsTheHostNameTyped(t *testing.T) {
	for _, tc := range []struct {
		name, stdin string
		lifted      bool
	}{
		{"host name", "fw-a\n", true},
		{"wrong name", "fw-b\n", false},
		{"yes", "y\n", false},
		{"empty", "\n", false},
		{"eof", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "gateway-ha-shared-wan.yml")
			e.ctl("seal", "on")
			e.stdin = tc.stdin
			rc := e.ctl("seal", "off")
			if (rc == 0) != tc.lifted || sealflag.On(filepath.Join(e.root, sealRel)) == tc.lifted {
				t.Fatalf("rc %d, sealed %v\n%s%s", rc, sealflag.On(filepath.Join(e.root, sealRel)), e.out, e.err)
			}
			if !strings.Contains(e.out.String(), "fw-a") {
				t.Errorf("the prompt does not name the host: %q", e.out)
			}
			if tc.lifted != strings.Contains(e.read("var/lib/dmz/ha/pair.log"), "seal off") {
				t.Errorf("log %q", e.read("var/lib/dmz/ha/pair.log"))
			}
		})
	}
}

func TestSeal_RHA52_NeedsHAAndNoPeer(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("seal", "status"); rc == 0 {
		t.Errorf("seal on a node without HA: rc %d", rc)
	}
	// status is per node: it answers with no peer, no guard and no daemon reachable
	e = newEnv(t, "gateway-ha-vpn.yml")
	e.ctl("seal", "on")
	if rc := e.ctl("seal", "status"); rc != 0 {
		t.Errorf("status rc %d %s", rc, e.err)
	}
}

// R-HA-52: a damaged file counts as sealed, never as open.
func TestSeal_RHA52_DamagedFileCountsAsSealed(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.write(sealRel, "{not json")
	if !sealflag.On(filepath.Join(e.root, sealRel)) {
		t.Error("a damaged seal file opened the seal")
	}
}

// R-HA-53: a failover, a role change in the VRRP state and maintenance never move or clear the seal; apply-side commands stay allowed.
func TestSeal_RHA53_AllowedCommandsAndFailoverDoNotMoveTheSeal(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.ctl("seal", "on")
	before := e.read(sealRel)
	e.write("run/dmz/ha.state", "MASTER\n")
	for _, args := range [][]string{{"status"}, {"maintenance", "on"}, {"history"}, {"maintenance", "off"}} {
		if rc := e.ctl(args...); rc != 0 {
			t.Errorf("%v while sealed: rc %d %s%s", args, rc, e.out, e.err)
		}
	}
	// the VRRP role changes under a seal: it stays on this node, on, with the same content
	for _, st := range []string{"BACKUP", "FAULT", "MASTER"} {
		e.write("run/dmz/ha.state", st+"\n")
		e.ctl("status")
		if e.read(sealRel) != before || !sealflag.On(filepath.Join(e.root, sealRel)) {
			t.Fatalf("the seal changed with the state %s", st)
		}
	}
	if rc := e.ctl("failover", "--wait", "0"); rc > 1 {
		t.Errorf("failover while sealed: rc %d %s%s", rc, e.out, e.err)
	}
	if strings.Contains(e.err.String(), "seal") {
		t.Errorf("failover mentions the seal: %s", e.err)
	}
	if e.read(sealRel) != before {
		t.Error("a failover moved or rewrote the seal")
	}
}

func TestSeal_RHA53_RePairRefusedWhileSealedAndFirstPairAllowed(t *testing.T) {
	e, oldPub := pairEnv(t, "")
	e.ctl("seal", "on")
	// the first pairing (no pin to replace) is allowed even while sealed
	if rc := e.pair(t, oldPub, "y\n"); rc != 0 {
		t.Fatalf("first pair while sealed: rc %d\n%s%s", rc, e.out, e.err)
	}
	_, newPub, _ := pairing.NewKey(rand.New(rand.NewSource(43)))
	if rc := e.pair(t, newPub, "y\n"); rc == 0 || !strings.Contains(e.err.String(), "dmzctl ha seal off") {
		t.Fatalf("re-pair while sealed: rc %d\n%s%s", rc, e.out, e.err)
	}
	if p := pairing.LoadPin(e.root + "/var/lib/dmz/ha/peer.json"); p == nil || p.Peer != oldPub {
		t.Errorf("the pin changed while sealed: %+v", p)
	}
	if !strings.Contains(e.read("var/lib/dmz/ha/pair.log"), "REFUSED: re-pair") {
		t.Errorf("log %q", e.read("var/lib/dmz/ha/pair.log"))
	}
	if rc := e.ctl("seal", "off", "--yes"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if rc := e.pair(t, newPub, "y\n"); rc != 0 {
		t.Errorf("re-pair after seal off: rc %d\n%s%s", rc, e.out, e.err)
	}
}

func TestSeal_RHA53_AutoSealOnlyForThePrimaryRole(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		role   string
		sealed bool
	}{{"primary", true}, {"secondary", false}, {"standalone", false}, {"", false}} {
		d := t.TempDir()
		f, lg := filepath.Join(d, "seal.json"), filepath.Join(d, "pair.log")
		got, err := sealflag.AutoSeal(f, lg, tc.role, "bootstrap", now)
		if err != nil || got != tc.sealed || sealflag.On(f) != tc.sealed {
			t.Errorf("role %q: sealed %v on %v err %v", tc.role, got, sealflag.On(f), err)
		}
		if b, _ := os.ReadFile(lg); strings.Contains(string(b), "seal on") != tc.sealed {
			t.Errorf("role %q: log %q", tc.role, b)
		}
	}
}
