// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// Tunnel key sync between the HA nodes (Q-HA-8 option C, R-HA-21). Both nodes must carry the same private key for a site-to-site or road-warrior tunnel (R-VPN-14): either
// can hold the VIP and the remote end must see one identity. The BACKUP (`ha.role: secondary`) pulls the PRIMARY's keys over the admin overlay's pinned, authenticated API and
// never overwrites a different key of its own: that is a conflict, reported, and the operator decides. The node keys of the overlay itself are not part of this (manual rotation).

// TunnelKey is one tunnel's key pair as the peer serves it. The private key travels only inside the pinned TLS channel, on a call that needs the apply scope.
type TunnelKey struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Private   string `json:"private"`
	Public    string `json:"public"`
}

// TunnelKeys is the answer of GET /v1/keys/tunnels.
type TunnelKeys struct {
	Tunnels []TunnelKey `json:"tunnels"`
}

// KeySyncResult says what a pull did, by tunnel name.
type KeySyncResult struct {
	Written   []string `json:"written,omitempty"`   // adopted from the peer (this node had no key for it)
	Unchanged []string `json:"unchanged,omitempty"` // already equal
	Conflicts []string `json:"conflicts,omitempty"` // this node holds a different private key: left alone
	Skipped   []string `json:"skipped,omitempty"`   // the peer has a tunnel this node's document does not, or a key that is not a WireGuard key
}

// wgKey is the form of a WireGuard key: 32 bytes in base64.
var wgKey = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// TunnelKeysOut is what this node serves to its peer: the key pairs of its site-to-site and road-warrior tunnels. Only an HA node serves them.
func (s *Service) TunnelKeysOut() (*TunnelKeys, error) {
	m, err := loadModel(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	if m.Ha == nil {
		return nil, errors.New("this node is not an HA node: it serves no tunnel keys")
	}
	out := &TunnelKeys{Tunnels: []TunnelKey{}}
	for _, t := range m.Tunnels() {
		priv, err1 := os.ReadFile(paths.RP(filepath.Join(t.KeyDir(), "private.key")))
		pub, err2 := os.ReadFile(paths.RP(filepath.Join(t.KeyDir(), "public.key")))
		if err1 != nil || err2 != nil {
			continue
		}
		out.Tunnels = append(out.Tunnels, TunnelKey{Name: t.Name, Namespace: t.Namespace, Private: strings.TrimSpace(string(priv)), Public: strings.TrimSpace(string(pub))})
	}
	return out, nil
}

// PullTunnelKeys makes the backup take the primary's keys for tunnels it has none for. It is for the BACKUP only: the primary creates keys on its first apply, the backup adopts them.
func (s *Service) PullTunnelKeys(ctx context.Context) (*KeySyncResult, error) {
	res, err := s.pullTunnelKeys(ctx)
	var off *SyncOffError
	if !errors.As(err, &off) && !(err != nil && strings.Contains(err.Error(), "does not pull")) {
		RecordSync("keys", err)
	}
	return res, err
}

func (s *Service) pullTunnelKeys(ctx context.Context) (*KeySyncResult, error) {
	if err := checkSyncOn(); err != nil {
		return nil, err
	}
	m, err := loadModel(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	if m.Ha == nil {
		return nil, errors.New("this node is not an HA node")
	}
	if m.Ha.IsPrimary() {
		return nil, errors.New("the primary does not pull tunnel keys: the backup pulls the primary's")
	}
	pc, err := s.peer()
	if err != nil {
		return nil, err
	}
	var in TunnelKeys
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := pc.Do(cctx, "GET", "/v1/keys/tunnels", nil, &in); err != nil {
		return nil, err
	}
	res := &KeySyncResult{}
	reload := map[string]bool{}
	for _, k := range in.Tunnels {
		t := m.Tunnel(k.Name) // the name picks the directory: the peer's own path is never used
		if t == nil || !wgKey.MatchString(k.Private) || !wgKey.MatchString(k.Public) {
			res.Skipped = append(res.Skipped, k.Name)
			continue
		}
		dir := paths.RP(t.KeyDir())
		have, err := os.ReadFile(filepath.Join(dir, "private.key"))
		switch {
		case err == nil && strings.TrimSpace(string(have)) == k.Private:
			res.Unchanged = append(res.Unchanged, t.Name)
		case err == nil && strings.TrimSpace(string(have)) != "":
			res.Conflicts = append(res.Conflicts, t.Name)
		default:
			if err := writeKeyPair(dir, k.Private, k.Public); err != nil {
				return res, fmt.Errorf("tunnel %s: %w", t.Name, err)
			}
			res.Written = append(res.Written, t.Name)
			reload[t.Namespace] = true
		}
	}
	for ns := range reload {
		if s.Mgr != nil && s.Mgr.Run != nil {
			s.Mgr.Run.Run(ctx, apply.Cmd{Argv: []string{"systemctl", "reload-or-restart", "dmz-vpn@" + ns + ".service"}})
		}
	}
	return res, nil
}

// writeKeyPair writes private.key (0600) and public.key (0644) in dir (0700), each through a temporary file and a rename.
func writeKeyPair(dir, priv, pub string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		name, text string
		mode       os.FileMode
	}{{"private.key", priv, 0o600}, {"public.key", pub, 0o644}} {
		tmp := filepath.Join(dir, f.name+".tmp")
		if err := os.WriteFile(tmp, []byte(f.text+"\n"), f.mode); err != nil {
			return err
		}
		if err := os.Chmod(tmp, f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return nil
}

// NotifyPeerKeys asks the peer to pull now (POST /v1/keys/sync there). The primary calls it after a configuration change is confirmed, so the backup learns new keys without a
// timer. Best effort: the peer also pulls when it starts and on request, and AL-HA-11 reports keys that differ.
func (s *Service) NotifyPeerKeys(ctx context.Context) {
	m, err := loadModel(s.ConfigPath)
	if err != nil || m.Ha == nil || !m.Ha.IsPrimary() {
		return
	}
	pc, err := s.peer()
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_ = pc.Do(cctx, "POST", "/v1/keys/sync", map[string]any{}, nil)
}

// SyncKeysAtStart is the backup's pull when its API starts; silent when there is nothing to do (not HA, the primary, no peer).
func (s *Service) SyncKeysAtStart(ctx context.Context) {
	if m, err := loadModel(s.ConfigPath); err != nil || m.Ha == nil || m.Ha.IsPrimary() {
		return
	}
	_, _ = s.PullTunnelKeys(ctx)
}

// (SyncKeysAtStart and NotifyPeerKeys keep quiet on a node that is switched off: the refusal is already the answer.)
