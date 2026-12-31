// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

// DoctorReport builds the `dmzctl doctor` report for a config path (set by internal/ctl/doctor; nil when that package is not linked).
var DoctorReport func(root, configPath string) any

// SelfTestReport runs the `dmzctl test` checks (R-CLI-44) in the daemon and returns the report; an unknown id is an error (set by internal/ctl/selftest; nil when that package is not linked).
var SelfTestReport func(root, configPath string, ids []string) (any, error)

// peerKeyTTL is how long the HA peer's digests are reused: the alert engine asks on every collection.
const peerKeyTTL = 60 * time.Second

// peerCache holds the peer's tunnel-key digests and when they were fetched.
type peerCache struct {
	mu      sync.Mutex
	at      time.Time
	digests map[string]string
	err     error
}

// peerDigests returns the HA peer's digests, fetched at most once per peerKeyTTL (a failed fetch is cached too).
func (s *Service) peerDigests() (map[string]string, error) {
	c := &s.peerKeys
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < peerKeyTTL {
		return c.digests, c.err
	}
	peer, err := s.peer()
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var out struct {
			Tunnels map[string]string `json:"tunnels"`
		}
		err = peer.Do(ctx, "GET", "/v1/keys/public", nil, &out)
		cancel()
		c.digests = out.Tunnels
	}
	c.at, c.err = time.Now(), err
	return c.digests, c.err
}

// sharedCache holds the peer's shared sections and when they were fetched.
type sharedCache struct {
	mu  sync.Mutex
	at  time.Time
	val map[string]string
	ver PeerVersion
	err error
}

// PeerVersion is what the peer says it is (R-HA-31): its pair protocol version and dmzd build. A node that predates R-HA-31 says neither. Blocked is
// the peer's sync.block (R-HA-57).
type PeerVersion struct {
	Protocol int
	Dmzd     string
	Blocked  []string
	Known    []string // the peer's shared sections (report-131); nil from a node before 2.1.80
	Schema   int64    // the peer's configuration schema (R-CFG-68); 0 from a node before it (schema 2)
}

// peerSectionDigests is the peer's per-section digests and version, fetched at most once per peerKeyTTL (a failed fetch is cached too).
func (s *Service) peerSectionDigests() (map[string]string, PeerVersion, error) {
	c := &s.peerShared
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < peerKeyTTL {
		return c.val, c.ver, c.err
	}
	peer, err := s.peer()
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var sh Shared
		err = peer.Do(ctx, "GET", "/v1/sync/shared", nil, &sh)
		cancel()
		c.val = SectionDigests(sh.Sections)
		c.ver = PeerVersion{Protocol: sh.PairProtocol, Dmzd: sh.DmzdVersion, Blocked: sh.Blocked, Known: sh.Known, Schema: sh.SchemaVersion}
	}
	c.at, c.err = time.Now(), err
	return c.val, c.ver, c.err
}

// syncRule is the drift and failing-sync alarms of an HA node (Q-HA-12): AL-HA-15 for a shared section that differs from the peer's, AL-HA-16 for a sync that failed.
// Both are quiet while the operator has sync switched off.
func (s *Service) syncRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		m, err := s.currentModel()
		if err != nil || m.Ha == nil {
			return nil
		}
		off, _ := ReadSyncHold(s.Root)
		var out []alerts.Cond
		if m.Admin != nil && m.Admin.PeerAPI != nil {
			if sh, err := s.SharedNow(); err == nil {
				peer, pv, perr := s.peerSectionDigests()
				// R-HA-31: while the nodes run different builds the drift alarm is held back (the plan hash carries the version), and a pair outside the window is AL-HA-16
				differ := perr == nil && pairing.VersionsDiffer(s.Version, s.pairProtocol(), pv.Dmzd, pv.Protocol)
				schemaErr := CheckSchema(sh.SchemaVersion, pv.Schema)
				differ = differ || (perr == nil && schemaErr != nil)    // R-CFG-68: two layouts are compared again once both are migrated
				skip := skipped(SharedSections, sh.Blocked, pv.Blocked) // R-HA-57: a blocked section's difference is intended
				if perr == nil {
					skip = append(skip, unknownTo(pv.Known)...) // report-131: a section the peer's build does not know is no drift
				}
				out = append(out, alerts.HADriftConds(withoutBlocked(SectionDigests(sh.Sections), skip), withoutBlocked(peer, skip), perr, off.Off, differ)...)
				if perr == nil {
					out = append(out, alerts.PairSkewConds(s.pairProtocol(), pv.Protocol, off.Off)...)
					out = append(out, alerts.SchemaSkewConds(schemaErr, off.Off)...)
				}
			}
		}
		res, _ := ReadSyncResults(s.Root)
		var fails []alerts.SyncFail
		for _, k := range []string{"push", "keys"} {
			if r, ok := res[k]; ok && !r.OK {
				if k == "keys" && len(MissingTunnelKeys(s.Root, m)) == 0 { // Q-HA-45: a failed key pull is a defect only while a key is missing
					continue
				}
				fails = append(fails, alerts.SyncFail{Kind: k, Cause: r.Cause, Message: r.Error})
			}
		}
		out = append(out, alerts.SyncFailConds(fails, off.Off)...)
		// R-HA-57: a block, or the switch, that stands longer than SyncBlockLimit is AL-HA-32 (info), so a block made for an upgrade is not forgotten
		blk := s.localBlock()
		since := SyncBlockSince(s.Root, blk, time.Now())
		if off.Off {
			since[SyncSwitchSubject] = off.Since
			if blk.Reason == "" || len(blk.Block) == 0 {
				blk.Reason = off.Reason
			}
		}
		out = append(out, alerts.SyncBlockLongConds(since, blk.Reason, time.Now(), SyncBlockLimit)...)
		// R-CLI-39: maintenance that stays on is an alert, never reverted by dmzd; the flag file's age is how long it has been on
		if st, err := os.Stat(paths.RP(s.Root, paths.HAMaintFile)); err == nil {
			b, _ := os.ReadFile(paths.RP(s.Root, paths.HAMaintFile))
			on := strings.TrimSpace(string(b)) == "1"
			out = append(out, alerts.MaintenanceLongConds(on, st.ModTime(), time.Now(), alerts.MaintenanceLimit)...)
		}
		return out
	}
}

// guardRule feeds the engine from the HA guard's status file: the lease witness (AL-WIT-1, 2, 5, R-SW-29) and the links (AL-HA-19, 24, R-HA-41). A node without the file has none.
func (s *Service) guardRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		var out []alerts.Cond
		if kb, err := os.ReadFile(paths.RP(s.Root, paths.HAKeyMismatch)); err == nil { // Q-HA-54 A: AL-HA-34 (the split guard writes it)
			out = alerts.KeyMismatchConds(kb, time.Now())
		}
		b, err := os.ReadFile(paths.RP(s.Root, paths.HAGuardFile))
		if err != nil {
			return out
		}
		out = append(out, alerts.GuardConds(b)...)
		if pb, err := os.ReadFile(paths.RP(s.Root, paths.HAPinFile)); err == nil { // R-HA-58: AL-HA-33
			out = append(out, alerts.PinConds(pb)...)
		}
		return out
	}
}

// keyRule is the tunnel-key rule of the alert engine: AL-WG-1 to 3 on every node, and AL-HA-11 on an HA node whose peer answers.
func (s *Service) keyRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond {
		m, err := s.currentModel()
		if err != nil {
			return nil
		}
		var kts []alerts.KeyTunnel
		var names []string
		for _, t := range m.Tunnels() {
			kts = append(kts, alerts.KeyTunnel{Name: t.Name, Private: paths.RP(s.Root, t.KeyDir()+"/private.key"), Public: paths.RP(s.Root, t.KeyDir()+"/public.key")})
			names = append(names, t.Name)
		}
		out := alerts.WGKeyConds(kts)
		out = append(out, alerts.SysctlConds(sysctl.ActiveDangerous(m.Sysctl, m.SysctlAlerts))...)
		if m.Ha != nil && m.Admin != nil && m.Admin.PeerAPI != nil {
			local, lerr := PublicKeyDigests(s.Root, s.configPath())
			if lerr == nil {
				peer, perr := s.peerDigests()
				out = append(out, alerts.HAKeyConds(names, local, peer, perr)...)
			}
		}
		return out
	}
}

// PublicKeyDigests is the SHA-256 (hex) of each tunnel's public key on this node, by tunnel name. Only public keys are served: the digests
// let an HA peer tell whether it holds the same key for a tunnel (Q-HA-8, Q-CLI-14) without the private key leaving the node.
// A tunnel whose public key is missing has no entry.
func PublicKeyDigests(root, configPath string) (map[string]string, error) {
	m, err := loadModel(configPath)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, t := range m.Tunnels() {
		b, err := os.ReadFile(paths.RP(root, filepath.Join(t.KeyDir(), "public.key")))
		if err != nil {
			continue
		}
		sum := sha256.Sum256([]byte(strings.TrimSpace(string(b))))
		out[t.Name] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// PeerFromConfig is the client for the HA peer's API as configured (admin.peer_api), for callers outside the server.
func PeerFromConfig(root, configPath string) (*PeerClient, error) {
	return (&Service{Root: root, ConfigPath: configPath}).peer()
}

func loadModel(configPath string) (*model.Model, error) {
	b, err := config.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	v, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	return model.Resolve(v)
}
