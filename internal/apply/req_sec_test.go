// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/base64"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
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
	p.AddFile("/etc/keepalived/keepalived.conf", "auth_pass @@HA_SECRET@@\n", plan.Component("ha"), plan.Mode(0o600), plan.Secret())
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

// R-SEC-58. TestSEC_RSEC58_PlaceholdersOnlyInMarkedFiles: the apply fills a secret placeholder in only where the renderer marked the file, never into a file other
// users can read, and only from the files an IPsec key may name.
func TestSEC_RSEC58_PlaceholdersOnlyInMarkedFiles(t *testing.T) {
	const text = "psk @@SECRET:/etc/dmz/ipsec/a.psk@@ other @@SECRET:/etc/dmz/wg/a/private.key@@ ha @@HA_SECRET@@\n"
	for _, tc := range []struct {
		name string
		opts []plan.FileOption
		want string // "" = the apply fails and the file is not there
	}{
		{"not marked", []plan.FileOption{plan.Mode(0o644)}, text},
		{"not marked, closed", []plan.FileOption{plan.Mode(0o600)}, text},
		{"marked", []plan.FileOption{plan.Mode(0o600), plan.Secret()}, "psk the-psk other  ha s3cret\n"},
		{"marked and open to others", []plan.FileOption{plan.Mode(0o644), plan.Secret()}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			p.AddFile("/etc/dmz/x.conf", text, append(tc.opts, plan.Component("firewall"))...)
			e, fsys, _ := newEnv(t, p, Extras{HASecretFile: "/etc/dmz/ha/vrrp.secret"}, nil)
			fsys.Put("/etc/dmz/ha/vrrp.secret", "s3cret\n", 0o600)
			fsys.Put("/etc/dmz/ipsec/a.psk", "the-psk\n", 0o600)
			fsys.Put("/etc/dmz/wg/a/private.key", "PRIVATE\n", 0o600)
			_, err := e.Apply(context.Background())
			got, _ := fsys.Content("/etc/dmz/x.conf")
			if (err != nil) != (tc.want == "") || got != tc.want {
				t.Errorf("err=%v, content %q, want %q", err, got, tc.want)
			}
		})
	}
}

// R-SEC-59 (A17-N1, A17-N3). TestSEC_RSEC59_PSKIsWrittenEncoded: a pre-shared key goes into swanctl.conf as `0s<base64>`, so a key that holds swanctl syntax
// (a `}` that closes the section and opens a connection, a `#` that cuts the key short) stays one opaque value; strongSwan's own encoded forms stay as they
// are, so their meaning does not change; a key the old raw form read differently is named in a warning.
func TestSEC_RSEC59_PSKIsWrittenEncoded(t *testing.T) {
	evil := "abcdefgh } } connections { evil { remote_addrs = 192.0.2.66 } }"
	for _, tc := range []struct {
		name, key, want string
		warn            bool
	}{
		{"swanctl syntax in the key", evil, "secret = 0s" + base64.StdEncoding.EncodeToString([]byte(evil)) + "\n", true},
		{"a # in the key", "first#second", "secret = 0sZmlyc3Qjc2Vjb25k\n", true},
		{"a plain key", "correct horse battery staple", "secret = 0sY29ycmVjdCBob3JzZSBiYXR0ZXJ5IHN0YXBsZQ==\n", false},
		{"strongSwan's hex form", "0x00ff10ab", "secret = 0x00ff10ab\n", false},
		{"strongSwan's base64 form", "0sc2VjcmV0", "secret = 0sc2VjcmV0\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			p.AddFile("/etc/swanctl/conf.d/dmzd-secrets.conf", "secret = @@PSK:/etc/dmz/ipsec/a.psk@@\n", plan.Mode(0o600), plan.Secret(), plan.Component("vpn"))
			e, fsys, _ := newEnv(t, p, Extras{Secrets: []secretfiles.Ref{{Key: secretfiles.KeyIPsecPSK, Path: "/etc/dmz/ipsec/a.psk"}}}, nil)
			fsys.Put("/etc/dmz/ipsec/a.psk", tc.key+"\n", 0o600)
			rep, err := e.Apply(context.Background())
			got, _ := fsys.Content("/etc/swanctl/conf.d/dmzd-secrets.conf")
			if err != nil || got != tc.want {
				t.Errorf("err=%v, content %q, want %q", err, got, tc.want)
			}
			warned := rep != nil && strings.Contains(strings.Join(rep.NonFatal, "\n"), "R-SEC-59")
			if warned != tc.warn {
				t.Errorf("warning=%v, want %v: %v", warned, tc.warn, rep)
			}
		})
	}
}
