// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
)

func TestClip_RFW5(t *testing.T) {
	long := strings.Repeat("a", 200)
	if got := fwClip(long); len(got) != 128 || !strings.HasSuffix(got, "...") {
		t.Errorf("len %d %q", len(got), got[120:])
	}
	// a multi-byte character cut in half is dropped, as the formula does
	s := strings.Repeat("a", 124) + "é" + strings.Repeat("b", 20)
	if got := fwClip(s); got != strings.Repeat("a", 124)+"..." {
		t.Errorf("got %q", got)
	}
	if fwClip("short") != "short" {
		t.Error("short comment changed")
	}
}

func TestStripCounter_RFW6(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`ip saddr @x counter drop`, `ip saddr @x drop`},
		{`counter jump drop_log comment "a counter b"`, `jump drop_log comment "a counter b"`},
		{`ip daddr @src_counter accept`, `ip daddr @src_counter accept`},
		{`x counter name ha_leak drop`, `x name ha_leak drop`},
		{`x my-counter y`, `x my-counter y`},
	} {
		if got := stripCounter(c.in); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIdent_RVPN15(t *testing.T) {
	if got := fwIdent("pol", "wg-0.a", "", "p"); got != "pol_wg_0_a__p" {
		t.Errorf("got %q", got)
	}
}

// Q-HA-9: the renderer's copy of the link-local heartbeat port must equal ll.DefaultPort, or the firewall opens a port the heartbeat does not use.
func TestLLHeartbeatPort_QHA9_EqualsLibraryDefault(t *testing.T) {
	if llHeartbeatPort != ll.DefaultPort {
		t.Fatalf("render llHeartbeatPort %d != ll.DefaultPort %d", llHeartbeatPort, ll.DefaultPort)
	}
}
