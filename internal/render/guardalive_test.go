// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-HA-43 (contract ha-lease 9.3 row 17): a shared-WAN pair with a lease witness gets a dead-man check of its guard as a keepalived track_script; a pair without one renders what it did.
func TestGuardAlive_RHA43_OnlyWithAWitness(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, witness string
		want          bool
	}{
		{"no witness", "", false},
		{"witness", "  witness_lease: {address: 192.168.17.50}\n", true},
	} {
		doc, err := config.Parse([]byte(strings.Replace(string(b), "ha:\n  enabled: true\n", "ha:\n  enabled: true\n"+c.witness, 1)))
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		pl := Render(m)
		ka, _ := fileText(pl, kaConf)
		script, hasScript := fileText(pl, GuardAliveScript)
		if got := strings.Contains(ka, "vrrp_script dmz_guard_alive"); got != c.want || strings.Contains(ka, "        dmz_guard_alive") != c.want || hasScript != c.want {
			t.Errorf("%s: keepalived has it %v, script file %v, want %v", c.name, got, hasScript, c.want)
		}
		if c.want {
			i := strings.Index(ka, "vrrp_script dmz_guard_alive")
			blk := ka[i : i+strings.Index(ka[i:], "}")]
			if strings.Contains(blk, "weight") {
				t.Errorf("a weight would only lower the priority; the check must fail the node: %s", blk)
			}
			if !strings.Contains(ka, "        dmz_wan_check\n        dmz_guard_alive\n") {
				t.Errorf("both scripts are tracked: %s", ka)
			}
			if !strings.Contains(script, "-le 10") {
				t.Errorf("the age limit is %d s: %s", GuardAliveMax, script)
			}
		}
	}
}

// The script itself: alive with a fresh status file, dead with a missing or stale one.
func TestGuardAlive_RHA43_TheScriptJudgesTheAgeOfTheStatusFile(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, "ha.guard")
	script := filepath.Join(dir, "guard-alive.sh")
	body := strings.Replace(sharedwanGuardAliveScript, "/run/dmz/ha.guard", status, 1)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func() bool { return exec.Command("/bin/sh", script).Run() == nil }
	if run() {
		t.Error("no status file: the guard is not alive")
	}
	if err := os.WriteFile(status, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !run() {
		t.Error("a fresh status file: alive")
	}
	old := time.Now().Add(-(GuardAliveMax + 5) * time.Second)
	if err := os.Chtimes(status, old, old); err != nil {
		t.Fatal(err)
	}
	if run() {
		t.Error("a stale status file: dead")
	}
}
