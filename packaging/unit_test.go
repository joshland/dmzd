// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"strings"
	"testing"
)

// R-ALERT-11, R-SEC (security.md): dmzd.service keeps its address-family restriction but allows AF_PACKET, which `arping -D` needs for the duplicate-address
// probe of AL-NET-9 (the bed's V19 found the engine silent where the doctor, run from a shell, saw the duplicate).
func TestUnit_RALERT11_DmzdMayProbeARP(t *testing.T) {
	b, err := os.ReadFile("arch/dmzd.service")
	if err != nil {
		t.Fatal(err)
	}
	var fams []string
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, "RestrictAddressFamilies="); ok {
			fams = strings.Fields(v)
		}
	}
	want := map[string]bool{"AF_UNIX": true, "AF_INET": true, "AF_INET6": true, "AF_NETLINK": true, "AF_PACKET": true}
	if len(fams) != len(want) {
		t.Fatalf("RestrictAddressFamilies=%v, want exactly %v", fams, want)
	}
	for _, f := range fams {
		if !want[f] {
			t.Errorf("unexpected family %s", f)
		}
	}
}
