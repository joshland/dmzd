// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/bootstrap"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// TestReceive_RAPI18_BundleCarriesThePairCA: the primary's HA secrets step makes the pair CA (Q-SEC-6), the bundle of `ha add` and `bootstrap --join`
// carries it as a common secret (R-SEC-47, R-CLI-79), the second box writes it identical (key 0600, certificate 0644, in /etc/dmz/ha), and the
// primary's own API key never travels (per node). A second box that has another CA is refused.
func TestReceive_RAPI18_BundleCarriesThePairCA(t *testing.T) {
	ev := &event{}
	x, _, _ := pairEnv(t, ev, goodRemote)
	if _, err := bootstrap.EnsurePrimarySecrets(x.c, x.pm); err != nil {
		t.Fatal(err)
	}
	proot := x.c.Env("DMZ_ROOT")
	ca, err := pairca.Load(proot)
	if err != nil {
		t.Fatalf("the primary's secrets step made no pair CA: %v", err)
	}
	// the primary's own API key, which must never travel
	apiKey := []byte("-----BEGIN EC PRIVATE KEY-----\nTHE-PRIMARYS-OWN-API-KEY\n-----END EC PRIVATE KEY-----\n")
	_ = os.MkdirAll(filepath.Join(proot, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(proot, "etc/dmz/api.key"), apiKey, 0o600)
	sdoc := x.conv.Secondary
	stext, err := ha.DumpPair(sdoc, "SECONDARY", "test")
	if err != nil {
		t.Fatal(err)
	}
	bundle, hashes, err := bootstrap.PrimaryBundle(x.c, x.pm, sdoc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bundle, []byte("THE-PRIMARYS-OWN-API-KEY")) {
		t.Fatal("the primary's API key is in the bundle (R-SEC-47: per node)")
	}
	if hashes["ca/key"] == "" || hashes["ca/cert"] == "" {
		t.Fatalf("the bundle's hashes do not cover the CA: %v", hashes)
	}
	receiveInto := func(root string) (int, string) {
		raw, _ := json.Marshal(receive{Doc: stext, Bundle: bundle, Hashes: hashes, From: "192.168.255.1"})
		out := &bytes.Buffer{}
		vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": filepath.Join(root, "etc/dmz/gateway.yml")}
		c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: out, Stdin: bytes.NewReader(raw), Env: func(k string) string { return vars[k] },
			Runner: &apply.FakeRunner{}, Now: time.Now, Ctx: context.Background()}
		rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "ha", Subs: []*cli.Spec{Spec()}}}}, []string{"ha", "add", "--receive"})
		return rc, out.String()
	}
	root := t.TempDir()
	if rc, out := receiveInto(root); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	got, err := pairca.Load(root)
	if err != nil || got.Fingerprint() != ca.Fingerprint() {
		t.Fatalf("the second box's CA: %v", err)
	}
	for f, mode := range map[string]os.FileMode{pairca.CAKeyFile: 0o600, pairca.CACertFile: 0o644} {
		if fi, err := os.Stat(filepath.Join(root, f)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, want mode %v", f, err, mode)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/dmz/api.key")); err == nil {
		t.Error("an API key was written on the second box")
	}
	// another CA on the second box is not replaced
	other := t.TempDir()
	if _, _, err := pairca.Ensure(other, "another", time.Now()); err != nil {
		t.Fatal(err)
	}
	if rc, out := receiveInto(other); rc == 0 || !strings.Contains(out, "pair CA") {
		t.Fatalf("another CA on the second box: rc %d\n%s", rc, out)
	}
}
