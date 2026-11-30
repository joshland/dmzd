// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// TestResync_RHA35: `dmzctl ha resync` runs conntrackd's role step by hand with --print and shows its lines; a step that cannot run says why; a node
// without HA refuses.
func TestResync_RHA35(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.run.On(`^/usr/lib/dmz/ha/conntrackd-role.sh --print$`, apply.Result{Stdout: "conntrackd role step: BACKUP, conntrackd -n (request resync)\n"})
	if rc := e.ctl("resync"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "conntrackd role step: BACKUP, conntrackd -n (request resync)\n") {
		t.Errorf("the step's line is not shown:\n%s", e.out)
	}
	if got := e.run.Ran("conntrackd-role.sh"); len(got) != 1 {
		t.Errorf("ran %v", got)
	}

	e = newEnv(t, "gateway-ha-vpn.yml")
	e.run.On(`conntrackd-role.sh`, apply.Result{Err: errNotFound{}})
	if rc := e.ctl("resync"); rc == 0 || !strings.Contains(e.err.String(), "is HA applied on this node?") {
		t.Errorf("missing step: rc %d err %q", rc, e.err)
	}

	e = newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("resync"); rc == 0 || !strings.Contains(e.err.String(), "HA is not configured on this node") {
		t.Errorf("standalone: rc %d err %q", rc, e.err)
	}
	if len(e.run.Ran("conntrackd-role.sh")) != 0 {
		t.Error("a standalone node ran the step")
	}
}

type errNotFound struct{}

func (errNotFound) Error() string { return "not found" }
