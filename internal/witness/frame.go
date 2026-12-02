// SPDX-License-Identifier: GPL-2.0-only

// Package witness is the HA lease witness of a shared-WAN pair (R-SW-29, Q-LEASE-2, Q-LEASE-7): the wire frames, the UDP server that runs inside
// `dmzd-witness` (or any dmzd), and the client a node's guard uses. The grant logic and the mode machine are internal/lease (Witness); this package adds the
// signed datagrams, the replay rules, the notice and hello, and the socket. Contract: docs/contracts/ha-lease.md, sections 8 and 9.
//
// The package is written for a small embedded box as much as for a server (docs/admin/WITNESS.md "Witness platforms"): the standard library only, no cgo, no
// dependency on systemd, on a dmzd layout or on a real-time clock. Durations use the monotonic clock; the wall clock is read only for the timestamp of a frame.
//
// Wire format: one JSON object per datagram (Frame), versioned. The MAC is the guard's own construction (ha.SignFrame) keyed with the witness key, with
// method "WL1" and path "/wl/<pair>" for requests and answers, "WB1" and "/wb/<pair>" for the notice, "WH1" and "/wh/<pair>" for the hello, so no kind of
// frame ever verifies as another. An answer echoes the request's boot and seq (rboot, rseq), so an answer is believed only for a request the client sent.
package witness

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// Version is the frame version; a frame of another version is dropped.
const Version = 1

// DefaultPort is the witness's UDP port (7946 is the link-local heartbeat). The nodes listen for the notice and the hello on the same port number.
const DefaultPort = 7947

// Frame kinds besides the answers (lease.KindGrant, KindRefuse, KindInfo).
const (
	KindReq    = "req"    // node to witness
	KindNotice = "notice" // witness to node: its death knell, a faulted notice with a cause (contract 9.13)
	KindHello  = "hello"  // witness to node: it has started (contract 9.13)
)

// MaxNode is the longest node name the witness accepts; MaxFrame the largest datagram it reads.
const (
	MaxNode  = 64
	MaxFrame = 1024
)

// Frame is the datagram, request, answer, notice and hello alike. Field order is the signing order (encoding/json emits struct order).
type Frame struct {
	V      int    `json:"v"`
	Kind   string `json:"kind"`
	Op     string `json:"op,omitempty"` // request: acquire, renew, release, probe, seize
	Node   string `json:"node"`         // request: the sender; answer, notice, hello: the node it is for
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
	Mode   string `json:"mode,omitempty"`          // the witness's mode (answer, notice, hello)
	Cause  string `json:"cause,omitempty"`         // why it is faulted or stopping
	Lost   bool   `json:"state_lost,omitempty"`    // the witness adopted an epoch above its own
	Start  int64  `json:"start_left_ms,omitempty"` // startup: what is left of S
	BackMS int64  `json:"back_ms,omitempty"`       // notice, shutdown-planned: how long the operator said
	Sig    string `json:"sig"`
}

func signKind(kind string) (method, prefix string) {
	switch kind {
	case KindNotice:
		return "WB1", "/wb/"
	case KindHello:
		return "WH1", "/wh/"
	}
	return "WL1", "/wl/"
}

func sign(key []byte, f Frame) string {
	f.Sig = ""
	body, _ := json.Marshal(f)
	method, prefix := signKind(f.Kind)
	return ha.SignFrame(key, method, prefix+f.Pair, body, f.TS)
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
	f, _, err := DecodeAny([][]byte{key}, b)
	return f, err
}

// DecodeAny is Decode against several accepted keys (a rotation, contract 9.7): it returns the index of the key that verified.
func DecodeAny(keys [][]byte, b []byte) (Frame, int, error) {
	var f Frame
	if len(b) > MaxFrame {
		return Frame{}, -1, errors.New("oversized frame")
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return Frame{}, -1, errors.New("malformed frame")
	}
	if f.V != Version {
		return Frame{}, -1, errors.New("unsupported version " + strconv.Itoa(f.V))
	}
	switch f.Kind {
	case KindReq, KindNotice, KindHello, lease.KindGrant, lease.KindRefuse, lease.KindInfo:
	default:
		return Frame{}, -1, errors.New("unknown kind")
	}
	for i, k := range keys {
		if hmac.Equal([]byte(f.Sig), []byte(sign(k, f))) {
			return f, i, nil
		}
	}
	return Frame{}, -1, errors.New("bad signature")
}

// Last is what a node remembers of the witness: the boot and seq of the last answer it accepted from it (the replay state of CheckNotice).
type Last struct {
	Boot, Seq uint64
	Seen      bool
}

// CheckNotice is the node's freshness check of a notice or a hello (contract 9.13, the library side of slice w4; the guard calls it in slice c2). It returns the
// frame when: the MAC verifies with one of the keys, the pair is the node's, the timestamp is within the replay window of now, and
//   - a notice names the boot of the last accepted answer and a seq above its last seq (a notice of any other incarnation, or a replay, is refused),
//   - a hello names a boot different from the last one seen (it announces a new incarnation).
//
// A captured notice therefore works at most once, only inside the window, only for the boot that sent it.
func CheckNotice(keys [][]byte, pair string, b []byte, now time.Time, last Last) (Frame, error) {
	f, _, err := DecodeAny(keys, b)
	if err != nil {
		return Frame{}, err
	}
	if f.Pair != pair {
		return Frame{}, errors.New("another pair")
	}
	if d := now.Unix() - f.TS; d > ha.ReplayWindow || d < -ha.ReplayWindow {
		return Frame{}, errors.New("timestamp outside the replay window")
	}
	switch f.Kind {
	case KindNotice:
		if f.Mode != lease.ModeFaulted || f.Cause == "" {
			return Frame{}, errors.New("a notice is a faulted notice with a cause")
		}
		if !last.Seen || f.Boot != last.Boot {
			return Frame{}, errors.New("notice of another boot")
		}
		if f.Seq <= last.Seq {
			return Frame{}, errors.New("replayed notice")
		}
	case KindHello:
		if last.Seen && f.Boot == last.Boot {
			return Frame{}, errors.New("hello of the boot already seen")
		}
	default:
		return Frame{}, errors.New("not a notice or a hello")
	}
	return f, nil
}
