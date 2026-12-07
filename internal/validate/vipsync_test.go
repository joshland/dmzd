// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestSyncKey_QHA18_VipPairV2: a schema 2 VIP pair may name ha.sync_key_file and ha.sync_port (the guard runs in every pair); the same checks apply as
// with a shared WAN, and a schema 1 document keeps the refusal.
func TestSyncKey_QHA18_VipPairV2(t *testing.T) {
	b, err := testutil.ReadExample("../../examples/vip-ha/node-a.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(string(b), "  sync_key_file: /etc/dmz/ha/sync.key\n", "", 1) // the example names the key (Q-HA-27); the cases add their own
	with := func(extra string) string { return strings.Replace(base, "  vrid: 10\n", "  vrid: 10\n"+extra, 1) }
	cases := []struct{ name, doc, want string }{
		{"key ok", with("  sync_key_file: /etc/dmz/ha/sync.key\n"), ""},
		{"key and port ok", with("  sync_key_file: /etc/dmz/ha/sync.key\n  sync_port: 7400\n"), ""},
		{"key relative", with("  sync_key_file: sync.key\n"), "ha.sync_key_file: must be an absolute path"},
		{"port bad", with("  sync_key_file: /etc/dmz/ha/sync.key\n  sync_port: 8000\n"), "ha.sync_port: 8000 is used by another service"},
		{"key outside the HA directory", with("  sync_key_file: /tmp/sync.key\n"), "ha.sync_key_file: must be a file directly in /etc/dmz/ha/"},
		{"v1 refuses", strings.Replace(with("  sync_key_file: /etc/dmz/ha/sync.key\n"), "schema_version: 2", "schema_version: 1", 1), "ha.sync_key_file: only with ha.wan.shared: true"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(c.doc))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && strings.Contains(errs, "sync_") || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// R-VAL-441 (Q-HA-27, option B): every schema 2 HA pair names ha.sync_key_file; a VIP pair without it is refused, there is no default path.
func TestSyncKey_RVAL441_RequiredInEverySchema2Pair(t *testing.T) {
	b, err := testutil.ReadExample("../../examples/vip-ha/node-a.yml")
	if err != nil {
		t.Fatal(err)
	}
	without := strings.Replace(string(b), "  sync_key_file: /etc/dmz/ha/sync.key\n", "", 1)
	if without == string(b) {
		t.Fatal("the example does not name the key")
	}
	for name, c := range map[string]struct{ doc, want string }{
		"vip pair with the key":    {string(b), ""},
		"vip pair without the key": {without, "ha.sync_key_file: required in every schema 2 HA pair"},
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := config.Parse([]byte(c.doc))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if (c.want == "") != (errs == "") || !strings.Contains(errs, c.want) {
				t.Errorf("errors %q, want %q", errs, c.want)
			}
		})
	}
}
