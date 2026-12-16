// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// R-SEC-51 (Q-PKG-9 3A): dmzd's AppArmor profile attaches to /usr/bin/dmzd in complain mode (with attach_disconnected for the unit's PrivateTmp),
// keeps a local include for site additions, never names dmzctl (the admin's tool stays unconfined, R-APPLY-64), and the Debian package installs it
// and loads it only where AppArmor is on.
func TestAppArmorProfile_RSEC51_ComplainAndShipped(t *testing.T) {
	b, err := os.ReadFile("apparmor/usr.bin.dmzd")
	if err != nil {
		t.Fatal(err)
	}
	p := string(b)
	if !strings.HasPrefix(p, "# SPDX-License-Identifier: GPL-2.0-only\n") {
		t.Error("no SPDX line")
	}
	head := regexp.MustCompile(`(?m)^profile dmzd /usr/bin/dmzd flags=\(([^)]*)\) \{$`).FindStringSubmatch(p)
	if head == nil {
		t.Fatal("no `profile dmzd /usr/bin/dmzd flags=(...)` line")
	}
	flags := map[string]bool{}
	for _, f := range strings.Split(head[1], ",") {
		flags[strings.TrimSpace(f)] = true
	}
	if !flags["complain"] || !flags["attach_disconnected"] || len(flags) != 2 {
		t.Errorf("flags %q, want complain and attach_disconnected (enforce is a decision after the rig, R-SEC-51)", head[1])
	}
	if !strings.Contains(p, "include if exists <local/usr.bin.dmzd>") {
		t.Error("no local include")
	}
	for _, ln := range strings.Split(p, "\n") {
		if r := strings.TrimSpace(ln); !strings.HasPrefix(r, "#") && strings.Contains(r, "dmzctl") {
			t.Errorf("a rule names dmzctl, which stays unconfined: %s", r)
		}
	}
	for _, need := range []string{"/etc/dmz/** rwlk,", "/run/dmz/** rwlk,", "/var/lib/dmz/** rwlk,"} {
		if !strings.Contains(p, need) {
			t.Errorf("missing %q", need)
		}
	}
	rules, _ := os.ReadFile("debian/rules")
	if !strings.Contains(string(rules), "install -Dm644 packaging/apparmor/usr.bin.dmzd $(D)/etc/apparmor.d/usr.bin.dmzd") {
		t.Error("debian/rules does not install the profile")
	}
	post, _ := os.ReadFile("debian/dmzd.postinst")
	if !strings.Contains(string(post), "aa-enabled -q") || !strings.Contains(string(post), "apparmor_parser -r -W -T /etc/apparmor.d/usr.bin.dmzd") {
		t.Error("dmzd.postinst does not load the profile where AppArmor is on")
	}
}
