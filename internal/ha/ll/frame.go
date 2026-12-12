// SPDX-License-Identifier: GPL-2.0-only

// Package ll is the native link-local heartbeat of an HA pair (Q-HA-9, layer 1; R-SW-36: every path is seen separately). Library only: no daemon
// wiring. For one named interface, with no configured address, a node
//
//   - waits until its fe80:: address is no longer tentative (DAD takes about 1.6 s after link up; bind fails with errno 99 until then),
//   - binds a UDP socket to [fe80::x%ifname]:Port,
//   - sends a signed hello to the all-nodes group ff02::1 (zone = the interface; the group needs no join, every IPv6 node is a member, and it
//     avoids a second membership to manage) and, once the peer's address is known from a valid frame, signed heartbeats to that address,
//   - keeps a Verdict per path.
//
// The multicast hello is discovery, not authentication: a frame is only believed (and its source only remembered) with a valid MAC.
//
// Wire format: one JSON object per datagram (Frame), versioned. The MAC is the guard's own construction (ha.SignFrame, the guard's own construction without the nonce, R-SW-18):
// HMAC-SHA256 keyed with the pair's HA key over method "\n" path "\n" time "\n" hex(SHA-256(body)), with method = "LL1", path = "/ll/<pair>/<iface>",
// time = the frame timestamp and body = the frame JSON with an empty Sig. The key is the pair's sync key (the guard's HMAC key, loaded by the
// caller); the formula's VRRP secret is up to 8 characters and too short to key an HMAC.
//
// Replay: a strictly increasing Seq per peer boot (Boot is random per process start) plus a timestamp window of ha.ReplayWindow. A frame of a new
// boot is accepted only when its timestamp is newer than the last accepted one of that peer, so a captured old boot cannot reset the counter.
package ll

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// Version is the frame version; a frame of another version is dropped.
const Version = 1

// Frame kinds.
const (
	KindHello     = "hello"
	KindHeartbeat = "hb"
	// KindBye is the death knell (contract ha-lease 9.5, R-HA-42): a guard that is stopped on purpose says so. A node that predates it drops the kind as unknown.
	KindBye = "bye"

	// Pairing (Q-HA-20, R-SW-38): commit, then reveal. Only `dmzctl ha pair` sends them; a node that predates pairing version 2 drops both as an unknown kind.
	KindPairCommit = "pc"
	KindPairReveal = "pr"

	// KindElect is keepalive-dmzd's advert (R-ELECT-7, R-ELECT-21; contract ha-lease section 3): the sender's view of one election, signed like every
	// frame. A node that predates it drops the kind as unknown. Its fields come after Why and are omitted when empty, so the bytes of every other
	// kind are unchanged.
	KindElect = "el"
)

// Frame is the datagram. Field order is the signing order (encoding/json emits struct order).
type Frame struct {
	V     int    `json:"v"`
	Kind  string `json:"kind"`
	Node  string `json:"node"`
	Pair  string `json:"pair"` // the vrid of the pair
	Iface string `json:"if"`
	Boot  uint64 `json:"boot"`
	Seq   uint64 `json:"seq"`
	TS    int64  `json:"ts"`              // epoch seconds
	Pub   string `json:"pub,omitempty"`   // a hello advertises the sender's pair public key (Q-HA-10); only the hello, never state; a reveal carries it too
	PV    int    `json:"pv,omitempty"`    // the pairing protocol version; pc and pr only (hello and heartbeat bytes stay what version 1 nodes sign)
	Com   string `json:"com,omitempty"`   // pc: the commitment, hex SHA-256 (pairing.Commit)
	Nonce string `json:"nonce,omitempty"` // pr: the nonce, hex, NonceLen bytes
	Role  string `json:"role,omitempty"`  // bye: "active" when the sender held the WAN when it stopped, else "standby"
	Epoch uint64 `json:"epoch,omitempty"` // bye: the witness epoch the sender held, 0 none
	Why   string `json:"why,omitempty"`   // bye: stop, restart, reboot or link
	// el only: the election (a slice's name), the sender's state, effective priority, election epoch (not the witness epoch above), preempt flag and
	// the peers it hears (R-ELECT-7).
	El    string   `json:"el,omitempty"`
	St    int      `json:"st,omitempty"`
	Pri   int      `json:"pri,omitempty"`
	EEp   uint64   `json:"eep,omitempty"`
	Pre   bool     `json:"pre,omitempty"`
	Hears []string `json:"hears,omitempty"`
	Sig   string   `json:"sig"`
}

func signPath(f Frame) string { return "/ll/" + f.Pair + "/" + f.Iface }

func sign(key []byte, f Frame) string {
	f.Sig = ""
	body, _ := json.Marshal(f)
	return ha.SignFrame(key, "LL1", signPath(f), body, f.TS)
}

// Encode signs and encodes a frame.
func Encode(key []byte, f Frame) []byte {
	f.V = Version
	f.Sig = sign(key, f)
	b, _ := json.Marshal(f)
	return b
}

// Peek parses a datagram without verifying its MAC: only to classify a frame that failed Decode (Q-HA-54), never to act on its content.
func Peek(b []byte) (Frame, error) {
	var f Frame
	if err := json.Unmarshal(b, &f); err != nil {
		return Frame{}, errors.New("malformed frame")
	}
	return f, nil
}

// Decode parses and verifies a datagram. It returns an error for malformed, wrong-version or badly signed frames.
func Decode(key, b []byte) (Frame, error) {
	var f Frame
	if err := json.Unmarshal(b, &f); err != nil {
		return Frame{}, errors.New("malformed frame")
	}
	if f.V != Version {
		return Frame{}, errors.New("unsupported version " + strconv.Itoa(f.V))
	}
	switch f.Kind {
	case KindHello, KindHeartbeat, KindBye, KindElect:
	case KindPairCommit, KindPairReveal:
		if f.PV != pairing.PairVersion {
			return Frame{}, errors.New("unsupported pairing version " + strconv.Itoa(f.PV))
		}
	default:
		return Frame{}, errors.New("unknown kind")
	}
	if !hmac.Equal([]byte(f.Sig), []byte(sign(key, f))) {
		return Frame{}, errors.New("bad signature")
	}
	return f, nil
}
