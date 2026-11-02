// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// PublicKeyDigests is the SHA-256 (hex) of each tunnel's public key on this node, by tunnel name. Only public keys are served: the digests
// let an HA peer tell whether it holds the same key for a tunnel (Q-HA-8, Q-CLI-14) without the private key leaving the node.
// A tunnel whose public key is missing has no entry.
func PublicKeyDigests(configPath string) (map[string]string, error) {
	m, err := loadModel(configPath)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, t := range m.Tunnels() {
		b, err := os.ReadFile(paths.RP(filepath.Join(t.KeyDir(), "public.key")))
		if err != nil {
			continue
		}
		sum := sha256.Sum256([]byte(strings.TrimSpace(string(b))))
		out[t.Name] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// PeerFromConfig is the client for the HA peer's API as configured (admin.peer_api), for callers outside the server.
func PeerFromConfig(configPath string) (*PeerClient, error) {
	return (&Service{ConfigPath: configPath}).peer()
}

func loadModel(configPath string) (*model.Model, error) {
	b, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	v, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	return model.Resolve(v)
}
