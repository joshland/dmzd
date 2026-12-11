// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/seal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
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

// TunnelKeys is the answer of GET /v1/keys/tunnels. Between paired nodes (Q-HA-13) the key pairs are not in it in the clear: Sealed holds them, sealed to the peer's pinned node key
// (internal/ha/seal), and Tunnels is empty. Without a pairing (a v4-mode pair without node keys) Tunnels carries them and the pinned TLS channel and the token are the protection.
type TunnelKeys struct {
	Tunnels []TunnelKey `json:"tunnels"`
	Sealed  string      `json:"sealed,omitempty"` // base64 of a seal.Seal blob whose plaintext is sealedKeys
}

// sealedKeys is what a Sealed blob holds: the key pairs and when they were sealed (a pull rejects an old blob: replay).
type sealedKeys struct {
	Issued  int64       `json:"issued"`
	Tunnels []TunnelKey `json:"tunnels"`
}

// sealContext is the context both ends give to the seal (a blob made for another purpose does not open here).
const sealContext = "dmzd/keys/tunnels/v1"

// sealMaxAge is how old a sealed blob may be when it is opened.
const sealMaxAge = 10 * time.Minute

// pairIdentity is this node's private pair key and the public key of the peer it is paired with (the pin), when both exist. Not paired: ok is false.
func pairIdentity(root string, m *model.Model) (priv, pinned string, ok bool) {
	pin := pairing.EffectivePin(m.Ha.PeerKey, pairing.LoadPin(paths.RP(root, paths.HAPeerPin)))
	if pin == "" {
		return "", "", false
	}
	priv, _, err := pairing.LoadKey(paths.RP(root, paths.HAPairKey))
	if err != nil {
		return "", "", false
	}
	return priv, pin, true
}

// KeySyncResult says what a pull did, by tunnel name.
type KeySyncResult struct {
	Written   []string         `json:"written,omitempty"`   // adopted from the peer (this node had no key for it)
	Unchanged []string         `json:"unchanged,omitempty"` // already equal
	Conflicts []string         `json:"conflicts,omitempty"` // this node holds a different private key: left alone
	Skipped   []string         `json:"skipped,omitempty"`   // the peer has a tunnel this node's document does not, or a key that is not a WireGuard key
	Tokens    *TokenSyncResult `json:"tokens,omitempty"`    // the API tokens taken from the peer (R-API-23)
}

// wgKey is the form of a WireGuard key: 32 bytes in base64.
var wgKey = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// TunnelKeysOut is what this node serves to its peer: the key pairs of its site-to-site and road-warrior tunnels. Only an HA node serves them.
func (s *Service) TunnelKeysOut() (*TunnelKeys, error) {
	m, err := loadModel(s.configPath())
	if err != nil {
		return nil, err
	}
	if m.Ha == nil {
		return nil, errors.New("this node is not an HA node: it serves no tunnel keys")
	}
	out := &TunnelKeys{Tunnels: []TunnelKey{}}
	for _, t := range m.Tunnels() {
		priv, err1 := secretfiles.Read(paths.RP(s.Root, filepath.Join(t.KeyDir(), "private.key")), secretfiles.Policy{}) // R-SEC-16
		pub, err2 := os.ReadFile(paths.RP(s.Root, filepath.Join(t.KeyDir(), "public.key")))
		if err1 != nil || err2 != nil {
			continue
		}
		out.Tunnels = append(out.Tunnels, TunnelKey{Name: t.Name, Namespace: t.Namespace, Private: strings.TrimSpace(string(priv)), Public: strings.TrimSpace(string(pub))})
	}
	if myPriv, pinned, paired := pairIdentity(s.Root, m); paired { // Q-HA-13: the keys leave sealed to the paired node, whoever asks (a stolen token reads nothing)
		plain, _ := json.Marshal(sealedKeys{Issued: time.Now().Unix(), Tunnels: out.Tunnels})
		blob, err := seal.Seal(myPriv, pinned, plain, []byte(sealContext))
		if err != nil {
			return nil, fmt.Errorf("sealing the tunnel keys to the paired node: %w", err)
		}
		return &TunnelKeys{Tunnels: []TunnelKey{}, Sealed: base64.StdEncoding.EncodeToString(blob)}, nil
	}
	return out, nil
}

// openKeys gives the key pairs of an answer: sealed ones are opened with this node's pair key and must come from the pinned peer, no older than sealMaxAge; a paired node refuses plaintext
// (a downgrade); an unpaired node takes plaintext as before and cannot open a sealed answer.
// R-SEC-33: shared secrets travel sealed to the paired node; a paired node refuses plaintext
func openKeys(root string, m *model.Model, in *TunnelKeys) ([]TunnelKey, error) {
	myPriv, pinned, paired := pairIdentity(root, m)
	switch {
	case in.Sealed == "" && paired && len(in.Tunnels) > 0:
		return nil, errors.New("the primary sent the tunnel keys unsealed although this node is paired with it: refused (the keys are sent sealed to the paired node's key)")
	case in.Sealed == "":
		return in.Tunnels, nil
	case !paired:
		return nil, errors.New("the primary sealed the tunnel keys to its paired node, but this node has no pair key and pin for it: run `dmzctl ha pair` first")
	}
	blob, err := base64.StdEncoding.DecodeString(in.Sealed)
	if err != nil {
		return nil, errors.New("the sealed tunnel keys are not base64")
	}
	plain, err := seal.Open(myPriv, pinned, blob, []byte(sealContext))
	if err != nil {
		return nil, err
	}
	var sk sealedKeys
	if err := json.Unmarshal(plain, &sk); err != nil {
		return nil, errors.New("the sealed tunnel keys are not what was expected")
	}
	if age := time.Since(time.Unix(sk.Issued, 0)); age > sealMaxAge || age < -sealMaxAge {
		return nil, fmt.Errorf("the sealed tunnel keys were made %s ago: refused (a replay, or the clocks differ by more than %s)", age.Round(time.Second), sealMaxAge)
	}
	return sk.Tunnels, nil
}

// PullTunnelKeys makes the backup take the primary's keys for tunnels it has none for. It is for the BACKUP only: the primary creates keys on its first apply, the backup adopts them.
func (s *Service) PullTunnelKeys(ctx context.Context) (*KeySyncResult, error) {
	res, err := s.pullTunnelKeys(ctx)
	var off *SyncOffError
	if !errors.As(err, &off) && !isBlocked(err) && !(err != nil && strings.Contains(err.Error(), "does not pull")) {
		RecordSync(s.Root, "keys", err)
	}
	return res, err
}

func (s *Service) pullTunnelKeys(ctx context.Context) (*KeySyncResult, error) {
	if err := checkSyncOn(s.Root); err != nil {
		return nil, err
	}
	blk := s.localBlock() // R-HA-57: keys and tokens are blocked one by one; both blocked, there is nothing to pull
	if blk.Blocks("keys") && blk.Blocks("tokens") {
		return nil, &SyncBlockedError{Cats: []string{"keys", "tokens"}, Reason: blk.Reason}
	}
	m, err := loadModel(s.configPath())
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
	res := &KeySyncResult{}
	if blk.Blocks("keys") {
		tr, err := s.pullTokens(ctx, m)
		res.Tokens = tr
		return res, err
	}
	var in TunnelKeys
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := pc.Do(cctx, "GET", "/v1/keys/tunnels", nil, &in); err != nil {
		if !isBlocked(err) || blk.Blocks("tokens") {
			return nil, err
		}
		tr, terr := s.pullTokens(ctx, m) // the peer blocks its keys (R-HA-57): the tokens still follow
		res.Tokens = tr
		if isBlocked(terr) {
			terr = err
		}
		return res, terr
	}
	keys, err := openKeys(s.Root, m, &in)
	if err != nil {
		return nil, err
	}
	reload := map[string]bool{}
	for _, k := range keys {
		t := m.Tunnel(k.Name) // the name picks the directory: the peer's own path is never used
		if t == nil || !wgKey.MatchString(k.Private) || !wgKey.MatchString(k.Public) {
			res.Skipped = append(res.Skipped, k.Name)
			continue
		}
		dir := paths.RP(s.Root, t.KeyDir())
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
	if blk.Blocks("tokens") {
		return res, nil
	}
	tr, err := s.pullTokens(ctx, m) // R-API-23: the tokens of the stack follow the keys, in the same pull
	res.Tokens = tr
	if isBlocked(err) { // the peer blocks its tokens: the keys came, the tokens stay as they are (R-HA-57)
		err = nil
	}
	return res, err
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
	m, err := loadModel(s.configPath())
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

// The backup's retry of a failed key pull (Q-HA-45: the owner lifted R-HA-21's "no timer"): 30 s after a failure, doubling up to 10 min.
const (
	keyRetryMin = 30 * time.Second
	keyRetryMax = 10 * time.Minute
)

// isBackup reports an HA node that is not the primary: the only node that pulls tunnel keys.
func (s *Service) isBackup() bool {
	m, err := loadModel(s.configPath())
	return err == nil && m.Ha != nil && !m.Ha.IsPrimary()
}

// RunKeyPulls is the backup's key pull for as long as its API runs (R-HA-21, Q-HA-45): one pull at the start, then, while the last key pull on record
// failed (at the start, after a primary's notice or on request), another after keyRetryMin, doubling up to keyRetryMax, until one succeeds. While the
// last pull succeeded it only re-reads the record every keyRetryMax and never calls the peer. sleep waits and reports false when the loop must end.
// Silent and immediate on every node that is not the backup.
func (s *Service) RunKeyPulls(ctx context.Context, sleep func(context.Context, time.Duration) bool) {
	if !s.isBackup() {
		return
	}
	_, _ = s.PullTunnelKeys(ctx)
	wait := keyRetryMin
	for {
		res, _ := ReadSyncResults(s.Root)
		r, ok := res["keys"]
		failed := ok && !r.OK
		d := keyRetryMax
		if failed {
			d = wait
		}
		if !sleep(ctx, d) {
			return
		}
		if !failed {
			wait = keyRetryMin
			continue
		}
		if !s.isBackup() { // the role changed under the loop
			return
		}
		_, _ = s.PullTunnelKeys(ctx)
		wait = min(wait*2, keyRetryMax)
	}
}

// SleepCtx waits d, or until ctx ends (false).
func SleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// MissingTunnelKeys names the configured tunnels that have no private key on this node (Q-HA-45: what makes a failed key pull a defect).
func MissingTunnelKeys(root string, m *model.Model) []string {
	var out []string
	for _, t := range m.Tunnels() {
		if _, err := os.Stat(paths.RP(root, t.KeyDir()+"/private.key")); err != nil {
			out = append(out, t.Name)
		}
	}
	return out
}

// (RunKeyPulls and NotifyPeerKeys keep quiet on a node that is switched off: the refusal is already the answer.)
