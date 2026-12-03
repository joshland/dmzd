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
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"os"
	"sort"
	"strconv"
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
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// Service is what the handlers call. ConfigPath is the document on disk; Mgr runs plans and applies.
type Service struct {
	Mgr        *apply.Manager
	ConfigPath string
	Root       string // DMZ_ROOT, read by the entry point (A-7)
	Version    string

	// PeerOverride replaces the peer client built from admin.peer (tests).
	PeerOverride *PeerClient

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
		b, err := os.ReadFile(s.ConfigPath)
		if err != nil {
			return apply.Input{}, "", nil, fmt.Errorf("no document given and %s cannot be read: %w", s.ConfigPath, err)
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
	var expected *apply.ChangePlan
	if r.Hash != "" {
		expected = &apply.ChangePlan{Hash: r.Hash}
	}
	p, rep, err := s.Mgr.Apply(ctx, in, digest, expected, time.Duration(r.WindowMinutes)*time.Minute)
	if err != nil {
		return nil, rep, err
	}
	if r.ManagedBy == managed.Terraform { // R-CLI-57: the first successful Terraform apply marks the box (an existing marker stays); best effort, the next apply retries
		_ = managed.Write(s.Root, time.Now())
	}
	s.mu.Lock()
	s.pending = nil
	if r.Save && r.Document != "" {
		s.pending = doc
	}
	s.mu.Unlock()
	return p, rep, nil
}

// Confirm keeps the applied configuration and, when the apply asked for it, writes the document to disk.
func (s *Service) Confirm(ctx context.Context, id string) error {
	if err := s.Mgr.Confirm(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	doc := s.pending
	s.pending = nil
	s.mu.Unlock()
	if doc != nil {
		tmp := s.ConfigPath + ".tmp"
		if err := os.WriteFile(tmp, doc, 0o640); err != nil {
			return fmt.Errorf("confirmed, but the document could not be saved: %w", err)
		}
		if err := os.Rename(tmp, s.ConfigPath); err != nil {
			return err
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
	return os.ReadFile(s.ConfigPath)
}

// Rollback restores the state before the pending apply.
func (s *Service) Rollback(ctx context.Context, reason string) error {
	s.mu.Lock()
	s.pending = nil
	s.mu.Unlock()
	return s.Mgr.Rollback(ctx, reason)
}

// canonical is a stable text of a loaded document: keys sorted, scalars typed.
func canonical(v any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case *config.Map:
			keys := x.Keys()
			names := make([]string, len(keys))
			byName := map[string]any{}
			for i, k := range keys {
				names[i] = fmt.Sprintf("%T:%v", k, k)
				byName[names[i]] = k
			}
			sort.Strings(names)
			b.WriteByte('{')
			for _, n := range names {
				b.WriteString(strconv.Quote(n) + ":")
				val, _ := x.Get(byName[n])
				walk(val)
				b.WriteByte(',')
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for _, e := range x {
				walk(e)
				b.WriteByte(',')
			}
			b.WriteByte(']')
		default:
			fmt.Fprintf(&b, "%T:%v", x, x)
		}
	}
	walk(v)
	return b.String()
}
