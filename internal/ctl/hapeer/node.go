// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import "context"

// Node is one node of the pair as the core sees it (R-CLI-84 to R-CLI-86): this node in-process (Local), or the other one over the ssh session, where the
// same Local runs under `dmzctl ha peer setup --respond` (remoteNode). Every method only reads, except where its comment says what it changes.
type Node interface {
	// Facts reads the node: its document, role and VRRP state, its daemon, its pair key and pin, its overlay devices and tokens.
	Facts(ctx context.Context) (*Facts, error)
	// Prepare makes sure the overlay keys, the API certificate and the peer token for the other node exist (existing ones reused) and returns them
	// sealed to the pinned peer. It may create keys, a certificate and a token; it changes no configuration and nothing a running service reads.
	Prepare(ctx context.Context, r PrepareReq) (*Offer, error)
	// Accept opens what the other node sealed to this one, checks the sender, the time and the nonce, and writes the token into this node's token file.
	Accept(ctx context.Context, r AcceptReq) (*Public, error)
	// Plan plans a document through the node's daemon.
	Plan(ctx context.Context, doc string) (*PlanResult, error)
	// Apply applies a document through the node's daemon under its rollback window (saved at the confirm) and returns the pending apply's id.
	Apply(ctx context.Context, r ApplyReq) (string, error)
	Confirm(ctx context.Context, id string) error
	Rollback(ctx context.Context) error
	// Probe calls the peer's API over the overlay with the address, pin and token of doc's admin.peer, and compares the shared sections and key digests.
	Probe(ctx context.Context, doc string) (*ProbeResult, error)
	// Revoke removes this node's peer tokens for the other node except the one whose hash is keep ("" removes all).
	Revoke(ctx context.Context, r RevokeReq) (int, error)
	// Teardown deletes the live wgadm devices, revokes every peer token for the other node and removes the token file (--undo).
	Teardown(ctx context.Context, peerName string) error
	// Doctor runs `dmzctl doctor`.
	Doctor(ctx context.Context) (*DoctorResult, error)
	// Journal switches the command journal on (Q-HA-36).
	Journal(ctx context.Context) error
}

// Facts is what a node reports about itself.
type Facts struct {
	Hostname  string   `json:"hostname"`
	Version   string   `json:"version"`
	Role      string   `json:"role"`  // ha.role
	State     string   `json:"state"` // /run/dmz/ha.state
	Maint     bool     `json:"maintenance"`
	Held      bool     `json:"held,omitempty"` // `dmzctl ha hold on` (R-HA-59) or the guard's hold: FAULT on purpose
	Doc       string   `json:"doc"`
	DocErr    string   `json:"doc_error,omitempty"`
	Admin     string   `json:"admin,omitempty"` // the admin section as YAML, "" when there is none
	OwnLAN    string   `json:"own_lan,omitempty"`
	HAPeer    string   `json:"ha_peer,omitempty"`
	UDPPorts  []int64  `json:"udp_ports,omitempty"` // tunnels' and wgha0's listen ports
	V6        []string `json:"v6,omitempty"`        // every IPv6 address or prefix the document names
	Daemon    bool     `json:"daemon"`
	Pending   string   `json:"pending,omitempty"` // the id of an apply that waits for its confirm
	Converged bool     `json:"converged"`
	Reasons   []string `json:"reasons,omitempty"`
	PairPub   string   `json:"pair_pub,omitempty"`
	PeerPin   string   `json:"peer_pin,omitempty"`
	WG        bool     `json:"wg"`
	SyncOff   bool     `json:"sync_off"`
	TokenHash string   `json:"token_hash,omitempty"` // sha256 of the token in /etc/dmz/peer/api.token
	// Links are the live wgadm devices with their addresses; Handshake the unix time of each one's last handshake (0: none yet).
	Links     map[string][]string `json:"links,omitempty"`
	Handshake map[string]int64    `json:"handshake,omitempty"`
	KeysSync  string              `json:"keys_sync,omitempty"` // the last key sync: "ok", or its cause
}

// PrepareReq asks a node for its side of the exchange.
type PrepareReq struct {
	Nonce    string   `json:"nonce"`
	PeerName string   `json:"peer_name"` // the other node's hostname: the token is named peer-<it>
	Paths    []string `json:"paths"`
	Keep     string   `json:"keep,omitempty"` // sha256 of the token the other node holds: kept when this node issued it (R-CLI-86)
	// Names are the overlay addresses this node gets: its API certificate from the pair CA names them already (R-API-19), so the apply does not
	// make the daemon issue it again.
	Names []string `json:"names,omitempty"`
	// CA is the pair CA the primary sealed to this node (the secondary's request only, R-API-18).
	CA []byte `json:"ca,omitempty"`
}

// Public is the part of a node's offer that is not secret: what goes into the other node's admin.peer.
type Public struct {
	From       string            `json:"from"`
	WGKeys     map[string]string `json:"wg_keys"` // path -> public key
	CertSHA256 string            `json:"cert_sha256"`
	TokenHash  string            `json:"token_hash"`
}

// Offer is a node's side of the exchange: the public part in the clear (for the record) and everything sealed to the pinned peer.
type Offer struct {
	Public  Public `json:"public"`
	Sealed  []byte `json:"sealed"`
	Created bool   `json:"token_created"`
	// The pair CA (R-API-18, R-API-19): CA is the primary's CA sealed to the secondary (the primary's offer only); CAFingerprint its SHA-256;
	// CACreated is true when this node made it (the primary) or wrote it (the secondary) in this run; CertIssued the reason this node's API
	// certificate was issued by the CA in this run ("" when it was right already, or the pair has no CA).
	CA            []byte `json:"ca,omitempty"`
	CAFingerprint string `json:"ca_fingerprint,omitempty"`
	CACreated     bool   `json:"ca_created,omitempty"`
	CertIssued    string `json:"cert_issued,omitempty"`
}

// AcceptReq hands a node what the other one sealed to it.
type AcceptReq struct {
	Sealed []byte `json:"sealed"`
	Nonce  string `json:"nonce"`
}

// PlanResult is the part of the daemon's plan the change-set guard reads.
type PlanResult struct {
	Hash     string   `json:"hash"`
	Files    []string `json:"files"`
	Packages []string `json:"packages"`
	Services []string `json:"services"`
	Drops    []string `json:"drops"`
	Removed  []string `json:"removed"`
	Error    string   `json:"error,omitempty"`
}

// Empty reports whether the plan changes nothing.
func (p *PlanResult) Empty() bool {
	return len(p.Files) == 0 && len(p.Packages) == 0 && len(p.Services) == 0 && len(p.Drops) == 0 && len(p.Removed) == 0
}

// ApplyReq is one apply through the daemon.
type ApplyReq struct {
	Doc    string `json:"doc"`
	Hash   string `json:"hash"`
	Window int    `json:"window"`
}

// ProbeResult is what one node saw of its peer over the overlay.
type ProbeResult struct {
	InSync   bool     `json:"in_sync"`
	ZoneDiff []string `json:"zone_diff,omitempty"`
	KeysDiff []string `json:"keys_diff,omitempty"` // tunnels whose public key digest differs or that one node lacks
}

// RevokeReq names the tokens to remove.
type RevokeReq struct {
	PeerName string `json:"peer_name"`
	Keep     string `json:"keep,omitempty"`
}

// DoctorResult is `dmzctl doctor` on a node.
type DoctorResult struct {
	Code int    `json:"code"`
	Text string `json:"text"`
}
