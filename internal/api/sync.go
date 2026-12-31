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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// Configuration sync between the HA nodes (docs/dev/design/overlay-api-v2.md S2b). Each node keeps its own gateway.yml (addresses, MACs, role differ); the sections
// below are the ones that must be equal on both. One node pushes them to the other over the admin overlay: plan on the peer, apply there under the rollback
// timer, check that the peer's API still answers, confirm.

// SharedSections are the top-level sections that are the same on both nodes (R-HA-18). `time` joined in 2.1.80 (report-131).
var SharedSections = []string{"firewall", "vpn", "dns", "monitor", "performance", "time"}

// LegacySharedSections are the shared sections of a node that does not say which it knows (before 2.1.80: no `known` field).
var LegacySharedSections = []string{"firewall", "vpn", "dns", "monitor", "performance"}

// CommonSections are the shared sections both nodes know, given the other node's `known` list (absent: the legacy list), in SharedSections' order.
// Only these are pushed, replaced, compared and alarmed on, so a node of either version never sends a section the other refuses, and never
// removes one the sender does not know (report-131).
func CommonSections(theirs []string) []string {
	if len(theirs) == 0 {
		theirs = LegacySharedSections
	}
	var out []string
	for _, n := range SharedSections {
		if slices.Contains(theirs, n) {
			out = append(out, n)
		}
	}
	return out
}

// unknownTo is the shared sections this node has that the other node does not know.
func unknownTo(theirs []string) []string {
	var out []string
	common := CommonSections(theirs)
	for _, n := range SharedSections {
		if !slices.Contains(common, n) {
			out = append(out, n)
		}
	}
	return out
}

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
	Schema     int64          // this node's configuration schema, sent in X-DMZ-Schema (R-CFG-68); 0: not sent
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
	if c.Schema != 0 {
		req.Header.Set(SchemaHeader, strconv.FormatInt(c.Schema, 10))
	}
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
	return &PeerClient{BaseURL: pa.URL, Token: string(tok), CertSHA256: pa.CertSHA256, CA: pairca.LoadPool(s.Root), Protocol: s.PairProtocol, Schema: schemaOfDoc(b)}, nil
}

// Shared is the shared sections of the document on disk, as YAML text, and their digest.
type Shared struct {
	Sections map[string]string `json:"sections"`
	Zones    ZoneSet           `json:"zones,omitempty"` // Q-HA-11: the shared keys of each lan[] zone
	Digest   string            `json:"digest"`
	// R-HA-31: what this node is, so the peer can check the window and hold the drift alarm back. A node that predates R-HA-31 sends neither (0 and "").
	PairProtocol int    `json:"pair_protocol"`
	DmzdVersion  string `json:"dmzd_version,omitempty"`
	// R-HA-57: this node's sync.block, so the sender leaves out what the receiver blocks (absent from a node that predates it: no block).
	Blocked     []string `json:"blocked,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
	// Known is the shared sections this node knows (report-131); absent from a node before 2.1.80, which knows LegacySharedSections.
	Known []string `json:"known,omitempty"`
	// SchemaVersion is this node's configuration schema (R-CFG-68); absent (0) from a node before it, which is schema 2.
	SchemaVersion int64 `json:"schema_version,omitempty"`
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
	blk := SyncBlockOf(b)
	return &Shared{Sections: sec, Zones: zs, Digest: d, PairProtocol: s.pairProtocol(), DmzdVersion: s.Version, Blocked: blk.Block, BlockReason: blk.Reason,
		Known: SharedSections, SchemaVersion: schemaOfDoc(b)}, err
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
	// R-HA-57: the categories the sender left out because either node blocks them. For each of them the request carries the receiver's own text (an
	// older receiver that does not read this field then keeps what it has).
	Skip []string `json:"skip,omitempty"`
	// Known is the shared sections the sender knows (report-131): the receiver replaces only those, so a section the sender does not know is
	// kept, not removed. Absent from a sender before 2.1.80: the legacy list.
	Known []string `json:"known,omitempty"`
}

// merged is the local document with the given shared sections. A category this node blocks (R-HA-57) must arrive as it is here: a request that
// would change it is refused.
func (s *Service) merged(sec map[string]string, zones ZoneSet, senderKnows []string) ([]byte, error) {
	names := CommonSections(senderKnows) // report-131: a section the sender does not know stays as it is here
	for n := range sec {
		ok := false
		for _, a := range names {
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
	if blk := SyncBlockOf(b); len(blk.Block) > 0 {
		own, err := config.Sections(b, names)
		if err != nil {
			return nil, err
		}
		var changed []string
		for _, n := range names {
			if blk.Blocks(n) && !sameSection(own[n], sec[n]) {
				changed = append(changed, n)
			}
		}
		if blk.Blocks("zones") {
			oz, err := ZonesOf(b)
			if err != nil {
				return nil, err
			}
			if len(zones) > 0 && len(CompareZoneSets(oz, zones)) > 0 {
				changed = append(changed, "zones")
			}
			zones = nil
		}
		if len(changed) > 0 {
			return nil, &SyncBlockedError{Cats: changed, Reason: blk.Reason}
		}
	}
	out, err := config.ReplaceSections(b, names, sec)
	if err != nil {
		return nil, err
	}
	return applyZones(out, zones) // Q-HA-11
}

// sameSection reports whether two section texts hold the same value ("" is an absent section).
func sameSection(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	va, ea := config.Parse([]byte(a))
	vb, eb := config.Parse([]byte(b))
	if ea != nil || eb != nil {
		return a == b
	}
	return canonical(va) == canonical(vb)
}

// SyncPlan is the plan of the local document with the peer's shared sections.
func (s *Service) SyncPlan(ctx context.Context, r SyncRequest) (*apply.ChangePlan, error) {
	if err := checkSyncOn(s.Root); err != nil { // Q-HA-12: a node with sync off takes nothing from its peer
		return nil, err
	}
	doc, err := s.merged(r.Sections, r.Zones, r.Known)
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
	doc, err := s.merged(r.Sections, r.Zones, r.Known)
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
	// R-HA-57: each node's sync.block; a blocked category's difference is intended and does not count against InSync.
	Blocked     SyncBlock `json:"blocked"`
	PeerBlocked SyncBlock `json:"peer_blocked"`
	// PeerUnknown is the shared sections this node has that the peer's build does not know (report-131): not compared, not pushed.
	PeerUnknown []string `json:"peer_unknown,omitempty"`
	// R-CFG-68, Q-CFG-19: both nodes' configuration schemas; SchemaSkew is the refusal while they differ ("" when they agree): the sync is paused.
	SchemaVersion     int64  `json:"schema_version,omitempty"`
	PeerSchemaVersion int64  `json:"peer_schema_version,omitempty"`
	SchemaSkew        string `json:"schema_skew,omitempty"`
}

// SectionDigest is one shared section's digest on this node and on the peer ("" where the section is absent).
type SectionDigest struct {
	Local string `json:"local"`
	Peer  string `json:"peer"`
	Equal bool   `json:"equal"`
	// Blocked names the node whose sync.block holds the section: "here", "peer" or "both"; "" when neither (R-HA-57).
	Blocked string `json:"blocked,omitempty"`
}

// HAStatusInfo is the `ha` part of GET /v1/status on an HA node (R-API-17): what this node alone knows about its role and its sync.
type HAStatusInfo struct {
	Role  string      `json:"role"`  // ha.role: primary or secondary
	State string      `json:"state"` // the VRRP state keepalived wrote (MASTER, BACKUP, FAULT); "" before the first one
	Sync  SyncHold    `json:"sync"`  // the sync switch (Q-HA-12); off false: on
	Last  SyncResults `json:"last"`  // the last push and key sync, by kind
	// Hold is the persistent hold of `dmzctl ha hold` (R-HA-59): on, no shared address on this node; since, when it was set. A damaged file reads
	// as on, as keepalived treats it.
	Hold HoldInfo `json:"hold"`
}

// HoldInfo is the hold part of HAStatusInfo (R-API-17, R-HA-59).
type HoldInfo struct {
	On    bool       `json:"on"`
	Since *time.Time `json:"since,omitempty"`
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
	if st, _ := holdflag.Read(paths.RP(s.Root, paths.HAHeldFile)); st.On {
		out.Hold.On = true
		if !st.Since.IsZero() {
			t := st.Since.UTC()
			out.Hold.Since = &t
		}
	}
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
	st.Blocked, st.PeerBlocked = SyncBlock{Block: loc.Blocked, Reason: loc.BlockReason}, SyncBlock{Block: theirs.Blocked, Reason: theirs.BlockReason}
	st.InSync = true
	st.PeerUnknown = unknownTo(theirs.Known)
	for _, n := range CommonSections(theirs.Known) { // report-131: a section the peer does not know is not a difference
		if ld[n] == "" && pd[n] == "" {
			continue
		}
		sd := SectionDigest{Local: ld[n], Peer: pd[n], Equal: ld[n] == pd[n], Blocked: blockedWhere(st.Blocked, st.PeerBlocked, n)}
		st.InSync = st.InSync && (sd.Equal || sd.Blocked != "")
		st.Sections[n] = sd
	}
	if blockedWhere(st.Blocked, st.PeerBlocked, "zones") == "" {
		st.InSync = st.InSync && len(st.ZoneDiff) == 0
	}
	if err := pairing.CheckWindow(loc.PairProtocol, theirs.PairProtocol); err != nil {
		st.Skew = err.Error()
	}
	st.SchemaVersion, st.PeerSchemaVersion = loc.SchemaVersion, theirs.SchemaVersion
	if st.PeerSchemaVersion == 0 {
		st.PeerSchemaVersion = peerSchemaDefault
	}
	if err := CheckSchema(loc.SchemaVersion, theirs.SchemaVersion); err != nil {
		st.SchemaSkew = err.Error()
	}
	return st, nil
}

// PushResult is what Push reports.
type PushResult struct {
	Changed bool              `json:"changed"`
	Plan    *apply.ChangePlan `json:"peer_plan"`
	// ZoneDiff is what differed in the shared zone keys before the push (Q-HA-11); the plan shows the resulting file changes.
	ZoneDiff []ZoneDiff `json:"zone_diff,omitempty"`
	// Skipped is the categories left out because either node blocks them (R-HA-57).
	Skipped []string `json:"skipped,omitempty"`
	// PeerUnknown is the shared sections not sent because the peer's build does not know them (report-131): upgrade the peer.
	PeerUnknown []string `json:"peer_unknown,omitempty"`
}

// Push sends this node's shared sections to the peer: plan there (a plan with an error stops the push), apply under the rollback timer, check that the peer's
// API still answers, confirm. A failure after the apply rolls the peer back at once; if even that call fails the peer's rollback timer does it.
func (s *Service) Push(ctx context.Context, windowMinutes int) (*PushResult, error) {
	res, err := s.push(ctx, windowMinutes)
	var off *SyncOffError
	if !errors.As(err, &off) && !isBlocked(err) { // a refusal by our own switch, or by a block on either node (R-HA-57), is not a failed attempt: it is the state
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
	if err := CheckSchema(loc.SchemaVersion, theirs.SchemaVersion); err != nil { // R-CFG-68: two layouts: nothing is planned, applied or confirmed
		return nil, err
	}
	// R-HA-57: a block on either node wins. Every category blocked: nothing to do. Otherwise a blocked section is sent as the peer has it, so the peer
	// (and a peer that predates the block) keeps its own, and only what is not blocked is compared and pushed.
	if own := s.localBlock(); own.All() {
		return nil, &SyncBlockedError{Cats: []string{"all"}, Reason: own.Reason}
	}
	if pb := (SyncBlock{Block: theirs.Blocked}); pb.All() {
		return nil, &SyncBlockedError{Peer: true, Cats: []string{"all"}, Reason: theirs.BlockReason}
	}
	names := CommonSections(theirs.Known) // report-131: only what the peer knows is sent and compared
	skip := skipped(append(append([]string{}, names...), "zones"), s.localBlock().Block, theirs.Blocked)
	send := map[string]string{}
	differ := false
	for _, n := range names {
		mine, ok := loc.Sections[n]
		if slices.Contains(skip, n) {
			mine, ok = theirs.Sections[n]
		} else if !sameSection(loc.Sections[n], theirs.Sections[n]) {
			differ = true
		}
		if ok {
			send[n] = mine
		}
	}
	zones := loc.Zones
	if slices.Contains(skip, "zones") {
		zones = theirs.Zones
	} else if len(CompareZoneSets(loc.Zones, theirs.Zones)) > 0 {
		differ = true
	}
	unknown := unknownTo(theirs.Known)
	if !differ {
		return &PushResult{Skipped: skip, PeerUnknown: unknown}, nil // already the same (or only blocked categories differ): nothing to plan or apply
	}
	req := SyncRequest{Sections: send, Zones: zones, WindowMinutes: windowMinutes, Skip: skip, Known: SharedSections}
	var cp apply.ChangePlan
	if err := pc.Do(ctx, "POST", "/v1/sync/plan", req, &cp); err != nil {
		return nil, fmt.Errorf("the peer cannot take these sections: %w", err)
	}
	if cp.Error != "" {
		return nil, fmt.Errorf("the peer's plan fails: %s", cp.Error)
	}
	res := &PushResult{Plan: &cp, ZoneDiff: CompareZoneSets(zones, theirs.Zones), Skipped: skip, PeerUnknown: unknown}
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
