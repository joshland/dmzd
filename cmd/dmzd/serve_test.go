// SPDX-License-Identifier: GPL-2.0-only

package main

import "testing"

// R-APPLY-2: the daemon manages /etc/resolv.conf by default and leaves it alone with --no-resolv-conf; nothing else of the defaults moves.
func TestServeOptions_RAPPLY2(t *testing.T) {
	d := serveOptions(false)
	if !d.ManageResolvConf || !d.ManageServices || !d.Validate {
		t.Errorf("defaults changed: %+v", d)
	}
	n := serveOptions(true)
	if n.ManageResolvConf || !n.ManageServices || !n.Validate {
		t.Errorf("--no-resolv-conf: %+v", n)
	}
}
