// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The signed sync channel of 11.10.1 (R-SW-18): HTTP/1.0 over the HA link, one request per connection. This file is the protocol without the
// sockets: Request and Reply are the messages, Transport carries them.

// Request is a call to the sync channel as it arrives or leaves: the method, the path exactly as sent, Content-Length, the two headers and the body.
type Request struct {
	Method, Path  string
	ContentLength int
	Time, Sig     string // X-Dmz-Time, X-Dmz-Sig
	Nonce         string // X-Dmz-Nonce: 128 random bits, hex (R-SW-42)
	From, To      string // X-Dmz-From, X-Dmz-To: the node roles of the sender and of the receiver (R-SW-42)
	Version       string // X-Dmz-Sync: SyncVersion
	Body          []byte
}

// SyncVersion is the version of the signed sync channel (R-SW-42): 2 signs the sender, the receiver and a nonce. There is no version 1 on the wire any more:
// the two nodes of a pair are upgraded together (until the compatibility window of Q-HA-19 exists).
const SyncVersion = "2"

// Reply is an answer: the status, X-Dmz-Time, X-Dmz-Sig (empty when unsigned) and the body.
type Reply struct {
	Status    int
	Time, Sig string
	From      string // X-Dmz-From: the responder's role (R-SW-42)
	Body      []byte
}

// Transport sends one request to the peer and returns its answer; it fails on a connection error or a timeout.
type Transport interface {
	RoundTrip(req Request, timeout time.Duration) (Reply, error)
}

func mac(secret []byte, parts ...string) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(h.Sum(nil))
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// NewNonce returns 128 random bits as 32 hex digits.
func NewNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand: " + err.Error()) // no entropy: nothing safe to do
	}
	return hex.EncodeToString(b[:])
}

// otherRole is the role of the peer of a node.
func otherRole(role string) string {
	if role == "primary" {
		return "secondary"
	}
	return "primary"
}

// SignRequest is HMAC(key, method "\n" path "\n" time "\n" nonce "\n" from "\n" to "\n" hex(SHA-256(body))) (R-SW-42, contract ha-guard 3.1).
func SignRequest(secret []byte, method, path string, body []byte, ts int64, nonce, from, to string) string {
	return mac(secret, method, path, strconv.FormatInt(ts, 10), nonce, from, to, sha256hex(body))
}

// SignFrame is the construction of the link-local heartbeat frames (internal/ha/ll, R-SW-36): HMAC(key, method "\n" path "\n" time "\n" hex(SHA-256(body))).
// Frames carry their own node ids, boot and sequence numbers; they do not use the nonce scheme of the TCP channel.
func SignFrame(secret []byte, method, path string, body []byte, ts int64) string {
	return mac(secret, method, path, strconv.FormatInt(ts, 10), sha256hex(body))
}

// SignResponse is HMAC(key, "resp" "\n" status "\n" time "\n" request signature "\n" request nonce "\n" responder "\n" hex(SHA-256(answer body))) (R-SW-42).
func SignResponse(secret []byte, status int, body []byte, ts int64, reqSig, nonce, responder string) string {
	return mac(secret, "resp", strconv.Itoa(status), strconv.FormatInt(ts, 10), reqSig, nonce, responder, sha256hex(body))
}

// Replay remembers the signatures seen inside the window: a captured request cannot be sent again (11.10.1: 10 s tolerance, 20 s of memory).
type Replay struct {
	Clock func() float64
	mu    sync.Mutex
	seen  map[string]float64
}

// NewReplay builds a replay cache on a clock in epoch seconds.
func NewReplay(clock func() float64) *Replay {
	return &Replay{Clock: clock, seen: map[string]float64{}}
}

// Fresh reports whether a request signed at ts is inside the window and its nonce is new, and records the nonce (R-SW-42: two calls in one second
// have two nonces, so they no longer collide).
func (r *Replay) Fresh(ts int64, nonce string) bool {
	now := r.Clock()
	if math.Abs(now-float64(ts)) > ReplayWindow {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for s, t := range r.seen {
		if now-t > 2*ReplayWindow {
			delete(r.seen, s)
		}
	}
	if _, dup := r.seen[nonce]; dup {
		return false
	}
	r.seen[nonce] = now
	return true
}

// Handler serves one (method, path): the body in, the HTTP status and the JSON answer out; an error is a 500 with the text.
type Handler func(body []byte) (int, []byte, error)

// Serve applies the server checks of 11.10.1 and R-SW-42 in order and calls the handler. self is this node's role.
func Serve(secret []byte, self string, handlers map[[2]string]Handler, replay *Replay, req Request) Reply {
	reply := func(status int, body []byte, reqSig string) Reply {
		ts := int64(replay.Clock())
		r := Reply{Status: status, Time: strconv.FormatInt(ts, 10), From: self, Body: body}
		if reqSig != "" {
			r.Sig = SignResponse(secret, status, body, ts, reqSig, req.Nonce, self)
		}
		return r
	}
	errBody := func(s string) []byte { return []byte(pyEncode(obj{{"error", s}})) }
	if req.ContentLength > MaxBody {
		return reply(413, errBody("too large"), "")
	}
	if req.Version != SyncVersion {
		return reply(403, errBody("unsupported sync version"), "")
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(req.Time), 10, 64)
	if err != nil {
		return reply(403, errBody("no timestamp"), "")
	}
	want := SignRequest(secret, req.Method, req.Path, req.Body, ts, req.Nonce, req.From, req.To)
	if !hmac.Equal([]byte(req.Sig), []byte(want)) || len(req.Nonce) != 32 {
		return reply(403, errBody("bad signature"), "")
	}
	// R-SW-42: a request is for this node and from the other one; a bounced copy of our own request, or a self-claim, is refused
	if req.From == self || req.To != self || req.From != otherRole(self) {
		return reply(403, errBody("wrong sender or receiver"), "")
	}
	if !replay.Fresh(ts, req.Nonce) {
		return reply(403, errBody("stale or replayed"), "")
	}
	fn := handlers[[2]string{req.Method, req.Path}]
	if fn == nil {
		return reply(404, errBody("unknown call"), req.Sig)
	}
	status, body, err := fn(req.Body)
	if err != nil { // a handler bug must not kill the channel
		return reply(500, errBody(err.Error()), req.Sig)
	}
	return reply(status, body, req.Sig)
}

// Timing is what a signed answer tells about the peer's clock (R-HA-34): the peer stamped the answer with the whole second Stamp, between T1 (the
// request left) and T2 (the answer arrived), both on this node's Clock. The answer is bound to the request's nonce and signature, so it cannot be a
// replay: even an answer outside the replay window is a true reading of the peer's clock.
type Timing struct {
	Stamp  int64
	T1, T2 float64
}

// PeerCall is a signed call to the peer. It fails when the peer does not answer or answers unsigned, badly signed or too late (11.10.1).
func PeerCall(secret []byte, self string, tr Transport, method, path string, body []byte, timeout time.Duration, clock func() float64) (int, []byte, error) {
	st, b, _, err := PeerCallTimed(secret, self, tr, method, path, body, timeout, clock)
	return st, b, err
}

// PeerCallTimed is PeerCall that also returns the Timing of an answer whose signature verified, including one refused as too old (the error is then
// "answer too old" and the Timing is not nil): a drifting peer is measured by the call the drift makes fail.
func PeerCallTimed(secret []byte, self string, tr Transport, method, path string, body []byte, timeout time.Duration, clock func() float64) (int, []byte, *Timing, error) {
	t1 := clock()
	ts := int64(t1)
	peer, nonce := otherRole(self), NewNonce()
	sig := SignRequest(secret, method, path, body, ts, nonce, self, peer)
	req := Request{Method: method, Path: path, Time: strconv.FormatInt(ts, 10), Sig: sig, Nonce: nonce, From: self, To: peer, Version: SyncVersion}
	if method == "POST" {
		req.Body, req.ContentLength = body, len(body)
	}
	rep, err := tr.RoundTrip(req, timeout)
	if err != nil {
		return 0, nil, nil, err
	}
	t2 := clock()
	rts, err := strconv.ParseInt(rep.Time, 10, 64)
	if err != nil {
		return 0, nil, nil, errors.New("answer without a timestamp")
	}
	if rep.From != peer || !hmac.Equal([]byte(rep.Sig), []byte(SignResponse(secret, rep.Status, rep.Body, rts, sig, nonce, peer))) {
		return 0, nil, nil, errors.New("answer with a bad signature")
	}
	tm := &Timing{Stamp: rts, T1: t1, T2: t2}
	if math.Abs(t2-float64(rts)) > ReplayWindow {
		return 0, nil, tm, errors.New("answer too old")
	}
	return rep.Status, rep.Body, tm, nil
}
