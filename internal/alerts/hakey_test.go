// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
	"time"
)

// Q-HA-54 A. TestKeyMismatch_RELECT21_FreshRecordRaisesALHA34: the guard's record of a peer heard with another key raises AL-HA-34 for 10 s
// after the last such frame; an old record, garbage or no paths give nothing.
func TestKeyMismatch_RELECT21_FreshRecordRaisesALHA34(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name string
		b    string
		want bool
	}{
		{"fresh", `{"at": 1799999995, "paths": ["ha0", "lan0"]}`, true},
		{"old", `{"at": 1799999980, "paths": ["ha0"]}`, false},
		{"garbage", `{"at":`, false},
		{"empty", ``, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := KeyMismatchConds([]byte(c.b), now)
			if (len(got) == 1) != c.want {
				t.Fatalf("got %v, want an alert %v", got, c.want)
			}
			if c.want && (got[0].ID != "AL-HA-34" || got[0].Severity != "critical" || !strings.Contains(got[0].Reason, "ha0, lan0")) {
				t.Errorf("%+v", got[0])
			}
		})
	}
}
