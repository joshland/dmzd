// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const heCfg = `schema_version: 2
wan:
  ipv6:
    tunnel:
      update: {tunnel_id: 1, username: u, password_file: /etc/dmz/he/update.secret}
ha:
  auth_pass_file: /etc/dmz/ha/vrrp.secret
`

// R-WEB-37 (Q-WEB-4): the install names the exact `dmzctl secret set` command for each missing secret file, and holds the HE update timer (the
// takeover) until the HE file exists; a present file is not named, and no content is read.
func TestSecrets_RWEB37_NamesCommandsAndHoldsTheTimer(t *testing.T) {
	root := t.TempDir()
	miss, err := MissingSecrets([]byte(heCfg), root)
	if err != nil || len(miss) != 2 {
		t.Fatalf("%v %v", miss, err)
	}
	var out bytes.Buffer
	if ReportMissingSecrets(&out, miss) {
		t.Error("the timer is armed with the HE update password missing")
	}
	for _, want := range []string{"sudo dmzctl secret set /etc/dmz/he/update.secret", "sudo dmzctl secret set /etc/dmz/ha/vrrp.secret", "not armed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/dmz/he"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/dmz/he/update.secret"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	miss, _ = MissingSecrets([]byte(heCfg), root)
	out.Reset()
	if len(miss) != 1 || !ReportMissingSecrets(&out, miss) || strings.Contains(out.String(), "not armed") {
		t.Errorf("with the HE file present the takeover may go on: %v\n%s", miss, out.String())
	}
}
