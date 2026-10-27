// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"crypto/hmac"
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
	Body          []byte
}

// Reply is an answer: the status, X-Dmz-Time, X-Dmz-Sig (empty when unsigned) and the body.
type Reply struct {
	Status    int
	Time, Sig string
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

// SignRequest is HMAC(key, method "\n" path "\n" time "\n" hex(SHA-256(body))) (11.10.1).
func SignRequest(secret []byte, method, path string, body []byte, ts int64) string {
	return mac(secret, method, path, strconv.FormatInt(ts, 10), sha256hex(body))
}

// SignResponse is HMAC(key, "resp" "\n" status "\n" time "\n" request signature "\n" hex(SHA-256(answer body))) (11.10.1).
func SignResponse(secret []byte, status int, body []byte, ts int64, reqSig string) string {
	return mac(secret, "resp", strconv.Itoa(status), strconv.FormatInt(ts, 10), reqSig, sha256hex(body))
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

// Fresh reports whether a request signed at ts with sig is inside the window and new, and records it.
func (r *Replay) Fresh(ts int64, sig string) bool {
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
	if _, dup := r.seen[sig]; dup {
		return false
	}
	r.seen[sig] = now
	return true
}

// Handler serves one (method, path): the body in, the HTTP status and the JSON answer out; an error is a 500 with the text.
type Handler func(body []byte) (int, []byte, error)

// Serve applies the server checks of 11.10.1 in order and calls the handler.
func Serve(secret []byte, handlers map[[2]string]Handler, replay *Replay, req Request) Reply {
	reply := func(status int, body []byte, reqSig string) Reply {
		ts := int64(replay.Clock())
		r := Reply{Status: status, Time: strconv.FormatInt(ts, 10), Body: body}
		if reqSig != "" {
			r.Sig = SignResponse(secret, status, body, ts, reqSig)
		}
		return r
	}
	errBody := func(s string) []byte { return []byte(pyEncode(obj{{"error", s}})) }
	if req.ContentLength > MaxBody {
		return reply(413, errBody("too large"), "")
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(req.Time), 10, 64)
	if err != nil {
		return reply(403, errBody("no timestamp"), "")
	}
	want := SignRequest(secret, req.Method, req.Path, req.Body, ts)
	if !hmac.Equal([]byte(req.Sig), []byte(want)) {
		return reply(403, errBody("bad signature"), "")
	}
	if !replay.Fresh(ts, req.Sig) {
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

// PeerCall is a signed call to the peer. It fails when the peer does not answer or answers unsigned, badly signed or too late (11.10.1).
func PeerCall(secret []byte, tr Transport, method, path string, body []byte, timeout time.Duration, clock func() float64) (int, []byte, error) {
	ts := int64(clock())
	sig := SignRequest(secret, method, path, body, ts)
	req := Request{Method: method, Path: path, Time: strconv.FormatInt(ts, 10), Sig: sig}
	if method == "POST" {
		req.Body, req.ContentLength = body, len(body)
	}
	rep, err := tr.RoundTrip(req, timeout)
	if err != nil {
		return 0, nil, err
	}
	rts, err := strconv.ParseInt(rep.Time, 10, 64)
	if err != nil {
		return 0, nil, errors.New("answer without a timestamp")
	}
	if !hmac.Equal([]byte(rep.Sig), []byte(SignResponse(secret, rep.Status, rep.Body, rts, sig))) {
		return 0, nil, errors.New("answer with a bad signature")
	}
	if math.Abs(clock()-float64(rts)) > ReplayWindow {
		return 0, nil, errors.New("answer too old")
	}
	return rep.Status, rep.Body, nil
}
