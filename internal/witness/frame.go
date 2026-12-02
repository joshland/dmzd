// SPDX-License-Identifier: GPL-2.0-only

// Package witness is the HA lease witness of a shared-WAN pair (R-SW-29, Q-LEASE-2, Q-LEASE-7): the wire frames, the UDP server that runs inside
// `dmzd-witness` (or any dmzd), and the client a node's guard uses. The grant logic is internal/lease (Witness); this package adds the signed
// datagrams, the replay rules and the socket. Contract: docs/contracts/ha-lease.md, section "The witness protocol".
//
// Wire format: one JSON object per datagram (Frame), versioned. The MAC is the guard's own construction (ha.SignFrame) keyed with the pair's sync key,
// with method "WL1" and path "/wl/<pair>", so a witness frame never verifies as a link-local heartbeat ("LL1"). A request names the pair, the node and
// the operation; an answer echoes the request's boot and seq (rboot, rseq), so an answer is believed only for a request the client sent.
package witness

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// Version is the frame version; a frame of another version is dropped.
const Version = 1

// DefaultPort is the witness's UDP port (7946 is the link-local heartbeat).
const DefaultPort = 7947

// KindReq is the request kind; an answer's kind is lease.KindGrant, KindRefuse or KindInfo.
const KindReq = "req"

// MaxNode is the longest node name the witness accepts; MaxFrame the largest datagram it reads.
const (
	MaxNode  = 64
	MaxFrame = 1024
)

// Frame is the datagram, request and answer alike. Field order is the signing order (encoding/json emits struct order).
type Frame struct {
	V      int    `json:"v"`
	Kind   string `json:"kind"`
	Op     string `json:"op,omitempty"` // request: acquire, renew, release, probe
	Node   string `json:"node"`         // request: the sender; answer: the requester
	Wit    string `json:"wit,omitempty"`
	Pair   string `json:"pair"`
	Boot   uint64 `json:"boot"`
	Seq    uint64 `json:"seq"`
	RBoot  uint64 `json:"rboot,omitempty"` // answer: the request's boot
	RSeq   uint64 `json:"rseq,omitempty"`  // answer: the request's seq
	TS     int64  `json:"ts"`              // epoch seconds
	Epoch  uint64 `json:"epoch"`           // request: the epoch the node believes it holds; answer: the current epoch
	Holder string `json:"holder,omitempty"`
	LMS    int64  `json:"l_ms,omitempty"`
	LeftMS int64  `json:"left_ms,omitempty"`
	Reason string `json:"reason,omitempty"`
	Sig    string `json:"sig"`
}

func signPath(pair string) string { return "/wl/" + pair }

func sign(key []byte, f Frame) string {
	f.Sig = ""
	body, _ := json.Marshal(f)
	return ha.SignFrame(key, "WL1", signPath(f.Pair), body, f.TS)
}

// Encode signs and encodes a frame.
func Encode(key []byte, f Frame) []byte {
	f.V = Version
	f.Sig = sign(key, f)
	b, _ := json.Marshal(f)
	return b
}

// Decode parses and verifies a datagram: malformed, oversized, wrong version, unknown kind or a bad MAC is an error.
func Decode(key, b []byte) (Frame, error) {
	var f Frame
	if len(b) > MaxFrame {
		return Frame{}, errors.New("oversized frame")
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return Frame{}, errors.New("malformed frame")
	}
	if f.V != Version {
		return Frame{}, errors.New("unsupported version " + strconv.Itoa(f.V))
	}
	switch f.Kind {
	case KindReq, lease.KindGrant, lease.KindRefuse, lease.KindInfo:
	default:
		return Frame{}, errors.New("unknown kind")
	}
	if !hmac.Equal([]byte(f.Sig), []byte(sign(key, f))) {
		return Frame{}, errors.New("bad signature")
	}
	return f, nil
}
