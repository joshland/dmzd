// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
)

// Q-HA-45, R-ALERT-5 (report-100): the doctor judges the present. A failed tunnel-key pull is the defect AL-HA-16 only while a configured tunnel
// has no private key on this node; once every tunnel has its key the old failure is a warning that names its time, and nothing fails the run.
func TestDiagnose_QHA45_KeyPullFailureIsADefectOnlyWhileAKeyIsMissing(t *testing.T) {
	f := newFixture(t, tunnels)
	env := Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerShared: sharedOfFile(t, f.cfg, "", "")}
	api.RecordSync(f.root, "keys", errors.New("dial tcp 10.20.0.2:8443: connect: connection refused"))
	keysRow := func() []Finding {
		var out []Finding
		for _, x := range Diagnose(env) {
			if x.Check == "ha.sync keys" {
				out = append(out, x)
			}
		}
		return out
	}
	r := keysRow()
	if len(r) != 1 || r[0].Level != Warn || r[0].Alert != "" || !strings.Contains(r[0].Text, "every tunnel") || !strings.Contains(r[0].Text, "UTC") {
		t.Fatalf("every key present: a warning with the failure's time, no alert: %+v", r)
	}
	if err := os.Remove(filepath.Join(f.root, "etc/dmz/wg/s2s-b/private.key")); err != nil {
		t.Fatal(err)
	}
	r = keysRow()
	if len(r) != 1 || r[0].Level != Defect || r[0].Alert != "AL-HA-16" || !strings.Contains(r[0].Text, "s2s-b") {
		t.Fatalf("a key missing: the defect AL-HA-16 naming the tunnel: %+v", r)
	}
	api.RecordSync(f.root, "keys", nil)
	if r := keysRow(); len(r) != 0 {
		t.Fatalf("a pull that succeeded leaves no row: %+v", r)
	}
}
