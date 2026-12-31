// SPDX-License-Identifier: GPL-2.0-only

// Package api is the management API of dmzd (R-API-1 to 5; docs/dev/design/overlay-api-v2.md S2): plan, apply with the rollback timer, confirm and
// rollback over HTTP. It is a thin layer on apply.Manager. The handler carries no authentication: the unix socket is root-only, and the network
// listener (tokens with scopes) wraps the same handler.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/addrwatch"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwansel"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/overview"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// Service is what the handlers call. ConfigPath is the document on disk; Mgr runs plans and applies.
type Service struct {
	// Uplinks is the multi-WAN selector (multiwan.md section 3); nil in a process that does not run it.
	Uplinks    *mwansel.Selector
	Mgr        *apply.Manager
	ConfigPath string
	// ResolveConfig, when set, names the document at each use instead of ConfigPath: a daemon started without --config follows the layout on disk, so
	// the split of R-CFG-61 made by a CLI apply while it runs (gateway.yml to node.yml and dmzd.yml) is seen at once (R-CFG-59).
	ResolveConfig func() string
	Root          string // DMZ_ROOT, read by the entry point (A-7)
	Version       string

	// PeerOverride replaces the peer client built from admin.peer (tests).
	PeerOverride *PeerClient
	// Migrations are the configuration's schema steps (R-MIG-28), dmzctl's, handed in by the daemon; nil: the routes say there are none here.
	Migrations Migrations

	// TokensPath is the token file the replication of R-API-23 reads and writes; empty: /etc/dmz/api-tokens.json under Root.
	TokensPath string

	// PairProtocol overrides the pair protocol version this node speaks (tests, R-HA-31); 0: pairing.ProtocolVersion.
	PairProtocol int

	// ConntrackStats replaces the `conntrackd -s` read of the pair-facts answer (tests, R-HA-36); nil: run conntrackd.
	ConntrackStats func() *ConntrackCounts

	// NamesSocket is the lease-names daemon's socket; empty: the packaged path.
	NamesSocket string

	// Emergency is the emergency listener's manager (R-CLI-58); nil: the daemon has none, and the routes answer 501.
	Emergency EmergencyControl

	// NodeExporter is the node exporter dmzd passes through (R-API-15); empty: NodeExporterURL.
	NodeExporter string

	// StatusRunner runs the read-only commands of the status routes (GET /v1/system: chronyc); nil: the observer's runner, else the host.
	StatusRunner apply.Runner

	// ListSAs reads charon's IPsec SAs for GET /v1/vpn/status (R-API-38); nil: over VICI at the box's socket.
	ListSAs func() ([]vici.SA, error)

	// ReadBoxFile reads a file of the box by its path there (a tunnel's public key, R-API-31); nil: the file under Root. The demo reads its memory.
	ReadBoxFile func(path string) ([]byte, error)

	// Overview is the landing view's short history (R-API-27); nil: GET /v1/overview answers 503.
	Overview *overview.History

	// Metrics and Alerts are the exporter and the alert engine (Observe sets them).
	Metrics  *metrics.Source
	Alerts   *alerts.Engine
	run      apply.Runner           // the commands the alert rules run (AL-NET-8 reads the links); Observe sets it
	boot     bootState              // the boot check's report of this boot (R-ALERT-9)
	uplink   addrwatch.MonitorCache // the wan.monitor pings, run in the background (AL-WAN-4, R-ALERT-14)
	wanGw    addrwatch.GatewayCache // the WAN gateway ping, run in the background (AL-WAN-3, R-ALERT-13)
	dups     addrwatch.Cache        // the duplicate-address probes, run in the background (AL-NET-9, R-ALERT-11)
	ddnsKick addrwatch.DDNSKick     // starts the ddns update when the WAN address changes (R-DNS-30)
	natWatch natleak.Watch          // when the daemon deletes conntrack entries without NAT (R-NAT-9)
	natMu    sync.Mutex

	// CaptureRunner runs the tcpdump of POST /v1/capture (R-AI-13); nil: the host (tests substitute a fake, no tcpdump runs).
	CaptureRunner apply.Runner
	captureBusy   sync.Mutex // one capture at a time: TryLock, a second request is 429

	peerShared sharedCache // the peer's shared sections, cached for the drift alarm (Q-HA-12)
	peerKeys   peerCache   // the HA peer's tunnel-key digests, cached for the key alerts (AL-HA-11)

	mu      sync.Mutex
	pending []byte // the document of the apply that waits for its confirm: written to ConfigPath at the confirm
	// pendingNode: that save may rewrite node.yml (R-CFG-60, Q-CFG-14); a rollback drops it with the document
	pendingNode bool
	// peerPending is the peer's pending apply of a VIP change made here (R-API-30): confirmed before this node's confirm, rolled back with its rollback
	peerPending string
}

// InvalidError is a document that does not validate.
type InvalidError struct{ Errors []string }

func (e *InvalidError) Error() string {
	return "the document is invalid: " + strings.Join(e.Errors, "; ")
}

// prepare parses, validates and renders a document (the empty document means the one on disk) and returns the engine's input and the
// digest of the normalised document (Q-APPLY-5).
func (s *Service) prepare(doc []byte) (apply.Input, string, []byte, error) {
	if len(doc) == 0 {
		b, err := config.ReadFile(s.configPath())
		if err != nil {
			return apply.Input{}, "", nil, fmt.Errorf("no document given and %s cannot be read: %w", s.configPath(), err)
		}
		doc = b
	}
	v, err := config.Parse(doc)
	if err != nil {
		return apply.Input{}, "", nil, &InvalidError{[]string{"invalid YAML: " + err.Error()}}
	}
	m, err := model.Resolve(v)
	if err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			return apply.Input{}, "", nil, &InvalidError{ce.Errors}
		}
		return apply.Input{}, "", nil, err
	}
	hooverlay.Attach(m, func(p string) string { return paths.RP(s.Root, p) })
	distro.Attach(m, func(p string) string { return paths.RP(s.Root, p) })
	in := apply.Input{Plan: render.Render(m), Extras: apply.ExtrasFromModel(m)}
	in.Extras.Secrets = secretfiles.Needed(v) // R-APPLY-63
	sum := sha256.Sum256([]byte(canonical(v)))
	return in, hex.EncodeToString(sum[:]), doc, nil
}

// Validate returns the error list of a document (empty: valid).
func (s *Service) Validate(doc []byte) []string {
	_, _, _, err := s.prepare(doc)
	var ie *InvalidError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ie):
		return ie.Errors
	}
	return []string{err.Error()}
}

// Plan is the change plan of a document against the host (nothing changes).
func (s *Service) Plan(ctx context.Context, doc []byte) (*apply.ChangePlan, error) {
	in, digest, _, err := s.prepare(doc)
	if err != nil {
		return nil, err
	}
	return s.Mgr.Plan(ctx, in, digest), nil
}

// ApplyRequest is the body of POST /v1/apply.
type ApplyRequest struct {
	Document      string `json:"document"`       // YAML; empty: the document on disk
	Hash          string `json:"hash"`           // the plan hash the client saw (R-APPLY-51); empty: plan and apply now
	WindowMinutes int    `json:"window_minutes"` // the rollback window, 0: the default
	Save          bool   `json:"save"`           // write the document to the configured path when the apply is confirmed
	ManagedBy     string `json:"managed_by"`     // "terraform": a successful apply marks the box Terraform-managed (R-CLI-57); other clients omit it
	// NodeWritable: the save at the confirm may rewrite node.yml (R-CFG-60, Q-CFG-14: `dmzctl addr`). Honoured only from root on the box (LocalRoot).
	NodeWritable bool `json:"node_writable"`
	// PeerVIP: the document changes ha.vip and the peer applies the same VIPs right after this node, under the same window (R-API-30, Q-WEB-16)
	PeerVIP bool `json:"peer_vip"`
}

// Apply applies a document under the confirm protocol.
func (s *Service) Apply(ctx context.Context, r ApplyRequest) (*apply.Pending, *apply.Report, error) {
	in, digest, doc, err := s.prepare([]byte(r.Document))
	if err != nil {
		return nil, nil, err
	}
	if err := s.checkProtected(ScopeOf(ctx), doc); err != nil { // R-SEC-39
		return nil, nil, err
	}
	if r.NodeWritable { // R-CFG-60: root on the box may have node.yml rewritten; from the network only the keys of Q-WEB-16, each with its scope
		if err := s.checkNodeKeys(ctx, doc); err != nil {
			return nil, nil, err
		}
	}
	// R-API-30: from the network a VIP change goes to both nodes; root on the box and the peer itself change only their own node
	peerVIP := !LocalRoot(ctx) && ScopeOf(ctx) != PeerScope && s.changesVIP(doc)
	if peerVIP && !r.PeerVIP {
		return nil, nil, &PeerVIPError{"a change of the VIPs is made on both nodes of the pair: review it on the page (peer_vip)"}
	}
	var expected *apply.ChangePlan
	if r.Hash != "" {
		expected = &apply.ChangePlan{Hash: r.Hash}
	}
	p, rep, err := s.Mgr.Apply(ctx, in, digest, expected, time.Duration(r.WindowMinutes)*time.Minute)
	if err != nil {
		return nil, rep, err
	}
	if peerVIP {
		if err := s.peerVIPApply(ctx, doc, r.WindowMinutes); err != nil {
			_ = s.Mgr.Rollback(ctx, "the peer could not apply the same VIPs")
			return nil, rep, &PeerVIPError{"the peer could not apply the same VIPs, so this node was rolled back: " + err.Error()}
		}
	}
	if r.ManagedBy == managed.Terraform { // R-CLI-57: the first successful Terraform apply marks the box (an existing marker stays); best effort, the next apply retries
		_ = managed.Write(s.Root, time.Now())
	}
	s.mu.Lock()
	s.pending, s.pendingNode = nil, false
	if r.Save && r.Document != "" {
		s.pending, s.pendingNode = doc, r.NodeWritable
	}
	s.mu.Unlock()
	return p, rep, nil
}

// Confirm keeps the applied configuration and, when the apply asked for it, writes the document to disk.
func (s *Service) Confirm(ctx context.Context, id string) error {
	if err := s.confirmPeer(ctx); err != nil { // R-API-30: the peer's VIPs first
		return err
	}
	if err := s.Mgr.Confirm(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	doc, node := s.pending, s.pendingNode
	s.pending, s.pendingNode = nil, false
	s.mu.Unlock()
	if doc != nil {
		// R-CFG-58: with the split layout the document is cut; an apply never writes node.yml, unless root on the box asked (R-CFG-60, Q-CFG-14).
		if err := config.WriteFile(s.configPath(), doc, 0o640, config.WriteOpts{NodeWritable: node}); err != nil {
			return fmt.Errorf("confirmed, but the document could not be saved: %w", err)
		}
	}
	go s.NotifyPeerKeys(context.Background()) // Q-HA-8: the primary tells the backup to pull; a no-op on every other node
	return nil
}

// LiveDocument is the document in force (R-OVL-7): the one an apply that waits for its confirm put in place, since it is written to ConfigPath only at
// the confirm, else the file. A rollback, by request or by the timer, ends the pending apply and with it the pending document.
func (s *Service) LiveDocument() ([]byte, error) {
	s.mu.Lock()
	doc := s.pending
	s.mu.Unlock()
	if doc != nil && s.Mgr != nil && s.Mgr.Status() != nil {
		return append([]byte(nil), doc...), nil
	}
	return config.ReadFile(s.configPath())
}

// Rollback restores the state before the pending apply.
func (s *Service) Rollback(ctx context.Context, reason string) error {
	s.mu.Lock()
	s.pending, s.pendingNode = nil, false
	s.mu.Unlock()
	s.rollbackPeer(ctx) // R-API-30
	return s.Mgr.Rollback(ctx, reason)
}

// canonical is a stable text of a loaded document: keys sorted, scalars typed.
func canonical(v any) string { return config.Canonical(v) }

// configPath is the document the daemon reads and writes now (R-CFG-59).
func (s *Service) configPath() string {
	if s.ResolveConfig != nil {
		return s.ResolveConfig()
	}
	return s.ConfigPath
}
