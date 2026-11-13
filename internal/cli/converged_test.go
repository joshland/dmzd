// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"strings"
	"testing"
)

// R-API-9: `dmzctl converged` exits 0 when converged and 1 with the reasons printed when not, and says so when the daemon is not running.
func TestConverged_RAPI9_ExitStatusAndReasons(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		rc               int
	}{
		{"converged", `{"converged":true,"reasons":[]}`, "converged\n", 0},
		{"converged with HA", `{"converged":true,"reasons":[],"ha":"MASTER"}`, "converged (HA MASTER)\n", 0},
		{"not converged", `{"converged":false,"reasons":["handler pending: reload nftables","unit kea-dhcp4.service: start pending"]}`,
			"not converged:\n  handler pending: reload nftables\n  unit kea-dhcp4.service: start pending\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, out, _, _ := testCtx()
			if rc := PrintConverged(c, []byte(tc.body)); rc != tc.rc || out.String() != tc.want {
				t.Errorf("rc %d out %q, want rc %d out %q", rc, out.String(), tc.rc, tc.want)
			}
		})
	}
	c, _, errb, _ := testCtx()
	if rc := PrintConverged(c, []byte("junk")); rc != 1 || !strings.Contains(errb.String(), "does not parse") {
		t.Errorf("junk: rc %d %q", rc, errb.String())
	}
	c, _, errb, _ = testCtx()
	c.Socket = ""
	if rc := runConverged(c, &Args{}); rc != 1 || !strings.Contains(errb.String(), "daemon is not running") {
		t.Errorf("no daemon: rc %d %q", rc, errb.String())
	}
}
