// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"strings"
	"testing"
)

// R-SW-29 (Q-LEASE-7): dmzd-witness.service is shipped by all three packagings, is sandboxed like the other dmz units (no capability, IP sockets only, a strict
// file system view with one state directory) and is never enabled by the package.
func TestUnit_RSW29_WitnessUnitIsShippedAndSandboxed(t *testing.T) {
	b, err := os.ReadFile("arch/dmzd-witness.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := string(b)
	for _, want := range []string{
		"ExecStart=/usr/bin/dmzd-witness serve --pair ${DMZD_WITNESS_PAIR}",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
		"RestrictAddressFamilies=AF_INET AF_INET6\n", "StateDirectory=dmzd-witness", "StateDirectoryMode=0700", "MemoryDenyWriteExecute=yes",
		"ConditionPathExists=/etc/dmz/ha/witness.key", "RuntimeDirectory=dmzd-witness", "After=network-online.target time-sync.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("dmzd-witness.service lacks %q", want)
		}
	}
	for _, bad := range []string{"AF_NETLINK", "AF_PACKET", "AF_UNIX", "CAP_"} {
		if strings.Contains(unit, bad) {
			t.Errorf("dmzd-witness.service must not mention %s", bad)
		}
	}
	for _, f := range []string{"arch/PKGBUILD", "rpm/dmzd.spec", "debian/rules"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "dmzd-witness.service") {
			t.Errorf("%s does not ship dmzd-witness.service", f)
		}
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.Contains(ln, "enable") && strings.Contains(ln, "dmzd-witness") && !strings.HasPrefix(strings.TrimSpace(ln), "#") {
				t.Errorf("%s enables the witness: %s", f, ln)
			}
		}
	}
}
