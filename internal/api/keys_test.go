// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"testing"
)

// The peer compares these digests (Q-HA-8): equal keys give equal digests, a missing public key gives no entry, and the private key never
// appears in the answer.
func TestPublicKeyDigests(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	example, err := testutil.ReadExample(filepath.Join("..", "..", "examples", "vip-ha", "node-a.yml"))
	if err != nil {
		t.Fatal(err)
	}
	tun := "\nvpn:\n  remote:\n    transit: 10.99.255.0/30\n    tunnels:\n      - name: s2s-a\n        listen_port: 51841\n        address: 172.31.11.1/30\n      - name: s2s-b\n        listen_port: 51842\n        address: 172.31.12.1/30\n"
	if err := os.WriteFile(cfg, append(example, tun...), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/dmz/wg/s2s-a")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "public.key"), []byte("PUB-A\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private.key"), []byte("PRIV-A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := PublicKeyDigests(root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("PUB-A"))
	if got["s2s-a"] != hex.EncodeToString(sum[:]) {
		t.Errorf("s2s-a digest %q: the digest is of the trimmed public key", got["s2s-a"])
	}
	if _, ok := got["s2s-b"]; ok {
		t.Errorf("s2s-b has no public key but has an entry")
	}
	for _, v := range got {
		if v == "PRIV-A" || v == "PUB-A" {
			t.Errorf("the answer carries key text, not a digest: %q", v)
		}
	}
}
