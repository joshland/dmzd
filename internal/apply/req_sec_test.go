// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-SEC-21. TestSEC_RSEC21_NoBackupOfTheOldVersion: replacing a rendered file keeps no copy of the previous version (a keepalived.conf backup would keep the old VRRP secret).
func TestSEC_RSEC21_NoBackupOfTheOldVersion(t *testing.T) {
	mk := func(content string) *plan.Plan {
		p := &plan.Plan{}
		p.AddFile("/etc/keepalived/keepalived.conf", content, plan.Component("ha"), plan.Mode(0o600))
		p.AddFile("/etc/kea/kea-dhcp4.conf", content, plan.Component("dhcp"))
		return p
	}
	e, fsys, _ := newEnv(t, mk("auth_pass oldsecret\n"), Extras{}, nil)
	apply(t, e)
	before := fsys.Paths()
	e2, _, _ := newEnvOn(t, fsys, mk("auth_pass newsecret\n"), Extras{}, nil)
	r := apply(t, e2)
	if len(r.Changes) == 0 {
		t.Fatal("the second apply changed nothing")
	}
	after := fsys.Paths()
	sort.Strings(before)
	sort.Strings(after)
	if strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Errorf("the file set changed after a replacement (backup copies?):\n before %q\n after  %q", before, after)
	}
	for _, p := range after {
		if c, _ := fsys.Content(p); strings.Contains(c, "oldsecret") {
			t.Errorf("%s still holds the old content", p)
		}
	}
}

// R-SEC-16. TestSEC_RSEC16_ApplyRefusesLooseSecretFile: the apply refuses an HA secret file with any group or other bit set.
func TestSEC_RSEC16_ApplyRefusesLooseSecretFile(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/keepalived/keepalived.conf", "auth_pass @@HA_SECRET@@\n", plan.Component("ha"), plan.Mode(0o600))
	tests := []struct {
		mode uint32
		ok   bool
	}{{0o600, true}, {0o400, true}, {0o640, false}, {0o604, false}, {0o660, false}, {0o644, false}}
	for _, tc := range tests {
		e, fsys, _ := newEnv(t, p, Extras{HASecretFile: "/etc/dmz/ha/vrrp.secret"}, nil)
		fsys.Put("/etc/dmz/ha/vrrp.secret", "s3cret\n", tc.mode)
		_, err := e.Apply(context.Background())
		if tc.ok != (err == nil) {
			t.Errorf("mode %04o: err=%v, want ok=%v", tc.mode, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "/etc/dmz/ha/vrrp.secret") {
			t.Errorf("mode %04o: the error does not name the file: %v", tc.mode, err)
		}
	}
}
