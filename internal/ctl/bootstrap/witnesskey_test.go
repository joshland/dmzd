// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-SW-29, R-SEC-47 (contract ha-lease 9.7): the witness key is a common secret of the pair. The bundle carries it when the document names it and also when the
// document names only ha.witness_lease (the default file); a pair with no witness carries nothing.
func TestCommonRefs_RSW29_WitnessKeyIsACommonSecret(t *testing.T) {
	cases := []struct {
		name string
		yml  string
		want []string
	}{
		{"no witness: nothing", "ha: {enabled: true, sync_key_file: /etc/dmz/ha/sync.key}\n", nil},
		{"witness with no key_file: the default file", "ha: {enabled: true, witness_lease: {address: 10.0.0.9}}\n", []string{"/etc/dmz/ha/witness.key"}},
		{"witness naming its key_file: once", "ha: {enabled: true, witness_lease: {address: 10.0.0.9, key_file: /etc/dmz/ha/wit2.key}}\n", []string{"/etc/dmz/ha/wit2.key"}},
	}
	for _, c := range cases {
		doc, err := config.Parse([]byte(c.yml))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range commonRefs(doc) {
			got = append(got, r.Path)
		}
		if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEnsurePrimarySecrets_RSW29_MakesTheWitnessKeyBesideTheSyncKey(t *testing.T) {
	root := t.TempDir()
	vars := map[string]string{"DMZ_ROOT": root}
	out := &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: out, Env: func(k string) string { return vars[k] }, Runner: &apply.FakeRunner{}, Now: time.Now, Ctx: context.Background()}
	m := &model.Model{Ha: &model.Ha{Role: "primary", SecretFile: "/etc/dmz/ha/vrrp.secret", SyncKeyFile: "/etc/dmz/ha/sync.key",
		WitnessLease: &model.WitnessLease{KeyFile: model.DefaultWitnessKeyFile}}}
	if _, err := EnsurePrimarySecrets(c, m); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	wk, err := os.ReadFile(filepath.Join(root, "etc/dmz/ha/witness.key"))
	if err != nil {
		t.Fatal("the witness key was not made:", err)
	}
	sk, _ := os.ReadFile(filepath.Join(root, "etc/dmz/ha/sync.key"))
	fi, _ := os.Stat(filepath.Join(root, "etc/dmz/ha/witness.key"))
	if len(bytes.TrimSpace(wk)) < 32 || fi.Mode().Perm() != 0o600 || bytes.Equal(wk, sk) {
		t.Errorf("witness key %q mode %v, equal to the sync key: %v (it must be independent, 0600, 32 bytes or more)", wk, fi.Mode().Perm(), bytes.Equal(wk, sk))
	}
	// a second run keeps it
	if _, err := EnsurePrimarySecrets(c, m); err != nil {
		t.Fatal(err)
	}
	if wk2, _ := os.ReadFile(filepath.Join(root, "etc/dmz/ha/witness.key")); !bytes.Equal(wk, wk2) {
		t.Error("an existing witness key was replaced")
	}
	// no witness: no key
	root2 := t.TempDir()
	vars["DMZ_ROOT"] = root2
	m.Ha.WitnessLease = nil
	if _, err := EnsurePrimarySecrets(c, m); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root2, "etc/dmz/ha/witness.key")); err == nil {
		t.Error("a witness key was made for a pair with no witness")
	}
}
