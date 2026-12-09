// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// Configuration sync between the HA nodes (docs/dev/design/overlay-api-v2.md S2b). Each node keeps its own gateway.yml (addresses, MACs, role differ); the sections
// below are the ones that must be equal on both. One node pushes them to the other over the admin overlay: plan on the peer, apply there under the rollback
// timer, check that the peer's API still answers, confirm.

// SharedSections are the top-level sections that are the same on both nodes.
var SharedSections = []string{"firewall", "vpn", "dns", "monitor", "performance"}

// PeerClient talks to the peer's API. The peer's certificate is accepted when it chains to the pair CA (CA) and names the address dialled, else when
// its leaf is the pinned one (R-API-21, the peer-sync contract section 2).
// R-API-5: the peer only with a certificate the pair CA issued for the address dialled, or the pin
type PeerClient struct {
	BaseURL    string
	Token      string
	CertSHA256 string
	CA         *x509.CertPool // the pair CA of this node; nil: the pin alone decides
	HTTP       *http.Client   // nil: a verifying client is made
	Protocol   int            // the pair protocol version sent in X-DMZ-Pair; 0: this build's (R-HA-31)
}

func (c *PeerClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	host := ""
	if u, err := url.Parse(c.BaseURL); err == nil {
		host = u.Hostname()
	}
	pin, pool := strings.ToLower(c.CertSHA256), c.CA
	return &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, //nolint:gosec // the certificate is checked in VerifyPeerCertificate: the pair CA and the name, else the pin
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return pairca.VerifyPeer(raw, pin, pool, host, time.Now())
		}}}}
}

// Do calls the peer; a non-2xx answer is an error carrying the peer's message. out may be nil.
func (c *PeerClient) Do(ctx context.Context, method, path string, in, out any) error {
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	pv := c.Protocol
	if pv == 0 {
		pv = pairing.ProtocolVersion
	}
	req.Header.Set(pairing.ProtocolHeader, strconv.Itoa(pv))
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("the peer is unreachable: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return fmt.Errorf("the peer answered %d: %s", resp.StatusCode, e.Error)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// peer builds the client from the document on disk (admin.peer), unless a test set one.
func (s *Service) peer() (*PeerClient, error) {
	if s.PeerOverride != nil {
		return s.PeerOverride, nil
	}
	b, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	v, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	m, err := model.Resolve(v)
	if err != nil {
		return nil, err
	}
	if m.Admin == nil || m.Admin.PeerAPI == nil {
		return nil, errors.New("no peer is configured (admin.peer)")
	}
	pa := m.Admin.PeerAPI
	tok, err := secretfiles.Read(pa.TokenFile, secretfiles.Policy{}) // R-SEC-16
	if err != nil {
		return nil, fmt.Errorf("the peer token: %w", err)
	}
	return &PeerClient{BaseURL: pa.URL, Token: string(tok), CertSHA256: pa.CertSHA256, CA: pairca.LoadPool(s.Root), Protocol: s.PairProtocol}, nil
}

// Shared is the shared sections of the document on disk, as YAML text, and their digest.
type Shared struct {
	Sections map[string]string `json:"sections"`
	Zones    ZoneSet           `json:"zones,omitempty"` // Q-HA-11: the shared keys of each lan[] zone
	Digest   string            `json:"digest"`
	// R-HA-31: what this node is, so the peer can check the window and hold the drift alarm back. A node that predates R-HA-31 sends neither (0 and "").
	PairProtocol int    `json:"pair_protocol"`
	DmzdVersion  string `json:"dmzd_version,omitempty"`
}

// SectionDigests is the SHA-256 (hex) of each shared section's text, by section name: what the drift alarm and the doctor compare (Q-HA-12).
func SectionDigests(sections map[string]string) map[string]string {
	out := make(map[string]string, len(sections))
	for n, t := range sections {
		sum := sha256.Sum256([]byte(t))
		out[n] = hex.EncodeToString(sum[:])
	}
	return out
}

// SharedSectionsOf is the shared sections of a document, as text by section name.
func SharedSectionsOf(doc []byte) (map[string]string, error) {
	return config.Sections(doc, SharedSections)
}

func sharedDigest(sections map[string]string, zones ZoneSet) (string, error) {
	names := make([]string, 0, len(sections))
	for n := range sections {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		v, err := config.Parse([]byte(sections[n]))
		if err != nil {
			return "", fmt.Errorf("section %s: %w", n, err)
		}
		b.WriteString(n + "=" + canonical(v) + "\n")
	}
	zn := make([]string, 0, len(zones))
	for n := range zones {
		zn = append(zn, n)
	}
	sort.Strings(zn)
	for _, n := range zn {
		for _, k := range ZoneKeys {
			if t, ok := zones[n][k]; ok {
				v, err := config.Parse([]byte(t))
				if err != nil {
					return "", fmt.Errorf("zone %s, %s: %w", n, k, err)
				}
				b.WriteString("zone " + n + "." + k + "=" + canonical(v) + "\n")
			}
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), nil
}

// SharedNow reads the shared sections of the document on disk.
func (s *Service) SharedNow() (*Shared, error) {
	b, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	sec, err := config.Sections(b, SharedSections)
	if err != nil {
		return nil, err
	}
	zs, err := ZonesOf(b)
	if err != nil {
		return nil, err
	}
	d, err := sharedDigest(sec, zs)
	return &Shared{Sections: sec, Zones: zs, Digest: d, PairProtocol: s.pairProtocol(), DmzdVersion: s.Version}, err
}

// pairProtocol is this node's pair protocol version (R-HA-31); the field lets a test play another version.
func (s *Service) pairProtocol() int {
	if s.PairProtocol != 0 {
		return s.PairProtocol
	}
	return pairing.ProtocolVersion
}

// CheckPeerProtocol is nil when the sender's pair protocol version (the X-DMZ-Pair header; absent means 0, a node that predates R-HA-31) is inside the window of this node's.
func (s *Service) CheckPeerProtocol(r *http.Request) error {
	pv, _ := strconv.Atoi(r.Header.Get(pairing.ProtocolHeader))
	return pairing.CheckWindow(s.pairProtocol(), pv)
}

// SyncRequest is the body of the peer-facing calls: the sections to take over.
type SyncRequest struct {
	Sections      map[string]string `json:"sections"`
	Zones         ZoneSet           `json:"zones,omitempty"` // Q-HA-11
	WindowMinutes int               `json:"window_minutes"`
}

// merged is the local document with the given shared sections.
func (s *Service) merged(sec map[string]string, zones ZoneSet) ([]byte, error) {
	for n := range sec {
		ok := false
		for _, a := range SharedSections {
			ok = ok || a == n
		}
		if !ok {
			return nil, fmt.Errorf("section %q is not shared between the nodes", n)
		}
	}
	b, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	out, err := config.ReplaceSections(b, SharedSections, sec)
	if err != nil {
		return nil, err
	}
	return applyZones(out, zones) // Q-HA-11
}

// SyncPlan is the plan of the local document with the peer's shared sections.
func (s *Service) SyncPlan(ctx context.Context, r SyncRequest) (*apply.ChangePlan, error) {
	if err := checkSyncOn(s.Root); err != nil { // Q-HA-12: a node with sync off takes nothing from its peer
		return nil, err
	}
	doc, err := s.merged(r.Sections, r.Zones)
	if err != nil {
		return nil, err
	}
	return s.Plan(ctx, doc)
}

// SyncApply applies the local document with the peer's shared sections and saves it at the confirm.
func (s *Service) SyncApply(ctx context.Context, r SyncRequest) (*apply.Pending, *apply.Report, error) {
	if err := checkSyncOn(s.Root); err != nil {
		return nil, nil, err
	}
	doc, err := s.merged(r.Sections, r.Zones)
	if err != nil {
		return nil, nil, err
	}
	return s.Apply(ctx, ApplyRequest{Document: string(doc), Save: true, WindowMinutes: r.WindowMinutes})
}

// SyncStatus compares the shared sections of this node and the peer.
type SyncStatus struct {
	Local  string `json:"local"`
	Peer   string `json:"peer"`
	InSync bool   `json:"in_sync"`
	// ZoneDiff is the per-zone difference of the shared zone keys (Q-HA-11); a zone on one side only is reported, not created.
	ZoneDiff []ZoneDiff `json:"zone_diff,omitempty"`
	// R-API-17 (optional fields, no pair protocol change): the digest of each shared section on both nodes, and both nodes' builds; Skew is the refusal
	// of R-HA-31 when the pair is outside the N/N-1 window ("" inside it).
	Sections         map[string]SectionDigest `json:"sections,omitempty"`
	PairProtocol     int                      `json:"pair_protocol"`
	PeerPairProtocol int                      `json:"peer_pair_protocol"`
	DmzdVersion      string                   `json:"dmzd_version,omitempty"`
	PeerDmzdVersion  string                   `json:"peer_dmzd_version,omitempty"`
	Skew             string                   `json:"skew,omitempty"`
}

// SectionDigest is one shared section's digest on this node and on the peer ("" where the section is absent).
type SectionDigest struct {
	Local string `json:"local"`
	Peer  string `json:"peer"`
	Equal bool   `json:"equal"`
}

// HAStatusInfo is the `ha` part of GET /v1/status on an HA node (R-API-17): what this node alone knows about its role and its sync.
type HAStatusInfo struct {
	Role  string      `json:"role"`  // ha.role: primary or secondary
	State string      `json:"state"` // the VRRP state keepalived wrote (MASTER, BACKUP, FAULT); "" before the first one
	Sync  SyncHold    `json:"sync"`  // the sync switch (Q-HA-12); off false: on
	Last  SyncResults `json:"last"`  // the last push and key sync, by kind
}

// HAStatus is the `ha` part of GET /v1/status; nil on a node without HA. A state file that cannot be read leaves its field empty.
func (s *Service) HAStatus(m *model.Model) *HAStatusInfo {
	if m == nil || m.Ha == nil {
		return nil
	}
	out := &HAStatusInfo{Role: m.Ha.Role}
	if b, err := os.ReadFile(paths.RP(s.Root, paths.HAStateFile)); err == nil {
		out.State = strings.ToUpper(strings.TrimSpace(string(b)))
	}
	out.Sync, _ = ReadSyncHold(s.Root)
	out.Last, _ = ReadSyncResults(s.Root)
	return out
}

// SyncStatus reads both digests.
func (s *Service) SyncStatus(ctx context.Context) (*SyncStatus, error) {
	loc, err := s.SharedNow()
	if err != nil {
		return nil, err
	}
	pc, err := s.peer()
	if err != nil {
		return nil, err
	}
	var theirs Shared
	if err := pc.Do(ctx, "GET", "/v1/sync/shared", nil, &theirs); err != nil {
		return nil, err
	}
	st := &SyncStatus{Local: loc.Digest, Peer: theirs.Digest, InSync: loc.Digest == theirs.Digest, ZoneDiff: CompareZoneSets(loc.Zones, theirs.Zones),
		Sections: map[string]SectionDigest{}, PairProtocol: loc.PairProtocol, PeerPairProtocol: theirs.PairProtocol, DmzdVersion: loc.DmzdVersion, PeerDmzdVersion: theirs.DmzdVersion}
	ld, pd := SectionDigests(loc.Sections), SectionDigests(theirs.Sections)
	for _, n := range SharedSections {
		if ld[n] == "" && pd[n] == "" {
			continue
		}
		st.Sections[n] = SectionDigest{Local: ld[n], Peer: pd[n], Equal: ld[n] == pd[n]}
	}
	if err := pairing.CheckWindow(loc.PairProtocol, theirs.PairProtocol); err != nil {
		st.Skew = err.Error()
	}
	return st, nil
}

// PushResult is what Push reports.
type PushResult struct {
	Changed bool              `json:"changed"`
	Plan    *apply.ChangePlan `json:"peer_plan"`
	// ZoneDiff is what differed in the shared zone keys before the push (Q-HA-11); the plan shows the resulting file changes.
	ZoneDiff []ZoneDiff `json:"zone_diff,omitempty"`
}

// Push sends this node's shared sections to the peer: plan there (a plan with an error stops the push), apply under the rollback timer, check that the peer's
// API still answers, confirm. A failure after the apply rolls the peer back at once; if even that call fails the peer's rollback timer does it.
func (s *Service) Push(ctx context.Context, windowMinutes int) (*PushResult, error) {
	res, err := s.push(ctx, windowMinutes)
	var off *SyncOffError
	if !errors.As(err, &off) { // a refusal by our own switch is not a failed attempt: the switch is the state
		RecordSync(s.Root, "push", err)
	}
	return res, err
}

func (s *Service) push(ctx context.Context, windowMinutes int) (*PushResult, error) {
	if err := checkSyncOn(s.Root); err != nil {
		return nil, err
	}
	loc, err := s.SharedNow()
	if err != nil {
		return nil, err
	}
	pc, err := s.peer()
	if err != nil {
		return nil, err
	}
	var theirs Shared
	if err := pc.Do(ctx, "GET", "/v1/sync/shared", nil, &theirs); err != nil {
		return nil, err
	}
	if err := pairing.CheckWindow(loc.PairProtocol, theirs.PairProtocol); err != nil { // R-HA-31: outside N/N-1 nothing is planned, applied or confirmed
		return nil, err
	}
	if theirs.Digest == loc.Digest {
		return &PushResult{}, nil // already the same: nothing to plan or apply
	}
	req := SyncRequest{Sections: loc.Sections, Zones: loc.Zones, WindowMinutes: windowMinutes}
	var cp apply.ChangePlan
	if err := pc.Do(ctx, "POST", "/v1/sync/plan", req, &cp); err != nil {
		return nil, fmt.Errorf("the peer cannot take these sections: %w", err)
	}
	if cp.Error != "" {
		return nil, fmt.Errorf("the peer's plan fails: %s", cp.Error)
	}
	res := &PushResult{Plan: &cp, ZoneDiff: CompareZoneSets(loc.Zones, theirs.Zones)}
	if cp.Empty() {
		return res, nil
	}
	var ap struct {
		Pending *apply.Pending `json:"pending"`
	}
	if err := pc.Do(ctx, "POST", "/v1/sync/apply", req, &ap); err != nil {
		return nil, fmt.Errorf("the peer's apply failed: %w", err)
	}
	res.Changed = true
	var ver map[string]string
	if err := pc.Do(ctx, "GET", "/v1/version", nil, &ver); err != nil {
		_ = pc.Do(ctx, "POST", "/v1/rollback", nil, nil)
		return res, fmt.Errorf("the peer's API did not answer after the apply; asked it to roll back: %w", err)
	}
	if ap.Pending == nil {
		return res, errors.New("the peer applied but reported no pending apply to confirm")
	}
	if err := pc.Do(ctx, "POST", "/v1/confirm", map[string]string{"id": ap.Pending.ID}, nil); err != nil {
		return res, fmt.Errorf("the peer's confirm failed (its timer will roll it back): %w", err)
	}
	return res, nil
}
