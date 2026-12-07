// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-SEC-5. TestSEC_RSEC5_NamesRejectTrailingNewline: a name with a trailing newline is refused (the check matches the whole string).
func TestSEC_RSEC5_NamesRejectTrailingNewline(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-6in4.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	parse := func(s string) any {
		t.Helper()
		doc, err := config.Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	if errs := Validate(parse(text)); len(errs) != 0 {
		t.Fatalf("the example is not valid: %v", errs)
	}
	tests := []struct{ name, from, to string }{
		{"hostname", "hostname: fw-a", `hostname: "fw-a\n"`},
		{"wan name", "name: wan0", `name: "wan0\n"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.from) {
				t.Skipf("example has no %q", tc.from)
			}
			mut := strings.Replace(text, tc.from, tc.to, 1)
			if errs := Validate(parse(mut)); len(errs) == 0 {
				t.Errorf("%s with a trailing newline is accepted", tc.name)
			}
		})
	}
}

// R-SEC-41. TestSecretFileConfinement_RSEC41: every *_file key is a file directly in its kind's directory; a path in another kind's directory, a subdirectory,
// a `..`, an uncleaned path and the file of another known secret are refused.
func TestSecretFileConfinement_RSEC41(t *testing.T) {
	ha, err := testutil.ReadExample(filepath.Join("..", "..", "examples", "shared-ha", "node-a-he.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(ha)
	validate := func(s string) []string {
		doc, err := config.Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return Validate(doc)
	}
	if errs := validate(text); len(errs) != 0 {
		t.Fatalf("the example is not valid: %v", errs)
	}
	tests := []struct{ name, from, to, want string }{
		{"vrrp secret in the he directory", "auth_pass_file: /etc/dmz/ha/vrrp.secret", "auth_pass_file: /etc/dmz/he/update.secret", "ha.auth_pass_file: must be a file directly in /etc/dmz/ha/"},
		{"vrrp secret is the sync key", "auth_pass_file: /etc/dmz/ha/vrrp.secret", "auth_pass_file: /etc/dmz/ha/sync.key", "ha.auth_pass_file: is the file of ha.sync_key_file"},
		{"vrrp secret flat", "auth_pass_file: /etc/dmz/ha/vrrp.secret", "auth_pass_file: /etc/dmz/ha.secret", "ha.auth_pass_file: must be a file directly in /etc/dmz/ha/"},
		{"vrrp secret in a subdirectory", "auth_pass_file: /etc/dmz/ha/vrrp.secret", "auth_pass_file: /etc/dmz/ha/x/vrrp.secret", "ha.auth_pass_file: must be a file directly in /etc/dmz/ha/"},
		{"vrrp secret with dotdot", "auth_pass_file: /etc/dmz/ha/vrrp.secret", "auth_pass_file: /etc/dmz/ha/../ha/vrrp.secret", "ha.auth_pass_file: must be a cleaned path"},
		{"vrrp secret is a directory", "auth_pass_file: /etc/dmz/ha/vrrp.secret", "auth_pass_file: /etc/dmz/ha", "ha.auth_pass_file: must be a file directly in /etc/dmz/ha/"},
		{"sync key in the tmp directory", "sync_key_file: /etc/dmz/ha/sync.key", "sync_key_file: /tmp/sync.key", "ha.sync_key_file: must be a file directly in /etc/dmz/ha/"},
		{"sync key is the broker password", "sync_key_file: /etc/dmz/ha/sync.key", "sync_key_file: /etc/dmz/he/update.secret", "ha.sync_key_file: must be a file directly in /etc/dmz/ha/"},
		{"sync key is the vrrp secret", "sync_key_file: /etc/dmz/ha/sync.key", "sync_key_file: /etc/dmz/ha/vrrp.secret", "ha.sync_key_file: must be a different file than ha.auth_pass_file"},
		{"broker password is a wireguard key", "password_file: /etc/dmz/he/update.secret", "password_file: /etc/dmz/wg/x/private.key", "password_file: must be a file directly in /etc/dmz/he/"},
		{"broker password is the vrrp secret", "password_file: /etc/dmz/he/update.secret", "password_file: /etc/dmz/ha/vrrp.secret", "password_file: must be a file directly in /etc/dmz/he/"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.from) {
				t.Fatalf("example has no %q", tc.from)
			}
			errs := strings.Join(validate(strings.Replace(text, tc.from, tc.to, 1)), "\n")
			if !strings.Contains(errs, tc.want) {
				t.Errorf("errors %q, want %q", errs, tc.want)
			}
		})
	}
}

// R-SEC-41. TestSecretFileConfinement_RSEC41_OSPFAndPeer: the OSPF key and the peer token are confined the same way.
func TestSecretFileConfinement_RSEC41_OSPFAndPeer(t *testing.T) {
	for _, tc := range []struct{ name, doc, want string }{
		{"ospf key in its directory", routingBase(t, routingOSPF), ""},
		{"ospf key flat", strings.Replace(routingBase(t, routingOSPF), "/etc/dmz/ospf/lan0.key", "/etc/dmz/ospf.lan0.key", 1), "auth.key_file: must be a file directly in /etc/dmz/ospf/"},
		{"ospf key in a subdirectory", strings.Replace(routingBase(t, routingOSPF), "/etc/dmz/ospf/lan0.key", "/etc/dmz/ospf/a/lan0.key", 1), "auth.key_file: must be a file directly in /etc/dmz/ospf/"},
		{"ospf key is the vrrp secret", strings.Replace(routingBase(t, routingOSPF), "/etc/dmz/ospf/lan0.key", "/etc/dmz/ha/vrrp.secret", 1), "auth.key_file: must be a file directly in /etc/dmz/ospf/"},
		{"ospf key is a known secret name in its own directory", strings.Replace(routingBase(t, routingOSPF), "/etc/dmz/ospf/lan0.key", "/etc/dmz/ospf/../peer/api.token", 1), "auth.key_file: must be a cleaned path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if tc.want == "" && errs != "" || !strings.Contains(errs, tc.want) {
				t.Errorf("errors %q, want %q", errs, tc.want)
			}
		})
	}
}
