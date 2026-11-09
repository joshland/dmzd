// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
)

// R-HA-18, Q-HA-12: `dmzctl ha sync off` switches sync off with the reason and who; status and `ha status` say so; `on` switches it back; the last results are shown with their message.
func TestSyncCommands_QHA12(t *testing.T) {
	e := sharedEnv(t)
	t.Setenv("DMZ_ROOT", e.root)
	if rc := e.ctl("sync", "status"); rc != 0 || !strings.Contains(e.out.String(), "sync             on") {
		t.Fatalf("a fresh node: rc %d %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("sync", "off", "--reason", "A/B test of the new pools"); rc != 0 {
		t.Fatalf("off: rc %d %s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "sync is now OFF") {
		t.Fatalf("off said: %s", e.out)
	}
	if rc := e.ctl("sync", "status"); rc != 0 || !strings.Contains(e.out.String(), "OFF:") || !strings.Contains(e.out.String(), "A/B test of the new pools") {
		t.Fatalf("status while off: rc %d %s", rc, e.out)
	}
	e.write("run/dmz/ha.state", "MASTER\n")
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), "sync             OFF:") {
		t.Fatalf("ha status while off: rc %d\n%s", rc, e.out)
	}
	if rc := e.ctl("sync", "on"); rc != 0 || !strings.Contains(e.out.String(), "sync is ON again") {
		t.Fatalf("on: rc %d %s", rc, e.out)
	}
	if h, _ := api.ReadSyncHold(); h.Off {
		t.Fatal("still off")
	}
	api.RecordSync("push", errString("the peer is unreachable: connection refused"))
	if rc := e.ctl("sync", "status"); rc != 0 || !strings.Contains(e.out.String(), "FAILED") || !strings.Contains(e.out.String(), "Nothing was sent") {
		t.Fatalf("status after a failed push: rc %d %s", rc, e.out)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
