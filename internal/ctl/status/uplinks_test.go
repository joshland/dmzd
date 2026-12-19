// SPDX-License-Identifier: GPL-2.0-only

package status

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwansel"
)

// TestFormatUplinks_RMWAN8: one line per member with its tier, state, round trip and loss; the active one is starred; the switch count closes it.
func TestFormatUplinks_RMWAN8(t *testing.T) {
	now := time.Unix(1000, 0)
	got := strings.Join(FormatUplinks([]mwansel.Status{
		{Name: "wan0", Tier: 1, State: mwan.Down, Loss: 1, Since: now.Add(-90 * time.Second)},
		{Name: "wan1", Index: 1, Tier: 2, State: mwan.Up, Active: true, RTT: 12300 * time.Microsecond, Loss: 0.05, Since: now.Add(-time.Hour)},
	}, 3, now), "\n")
	want := "  MEMBER       TIER STATE          RTT   LOSS  SINCE\n" +
		"  wan0         1    down             -   100%  1m30s ago\n" +
		"* wan1         2    up          12.3ms     5%  1h0m0s ago\n" +
		"* carries new connections; 3 switches since dmzd started"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
