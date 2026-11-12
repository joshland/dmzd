// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strconv"
	"testing"
)

// FuzzServe (A-4b, S-3, R-SW-42): the sync channel's server side takes any request (method, path, headers, body) without a panic and answers with a
// status it documents; a request that is not signed over exactly these fields is never served (never a 200 from the handler). With sign set the
// signature is computed over the fuzzed fields, so the fuzzer also reaches the checks behind the MAC (sender, receiver, replay, handler lookup).
func FuzzServe(f *testing.F) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	nonce := "0123456789abcdef0123456789abcdef"
	ts := int64(1761400000)
	seed := func(method, path, from, to, version string, body []byte, sign bool) {
		f.Add(method, path, strconv.FormatInt(ts, 10), nonce, from, to, version, "", body, sign)
	}
	seed("GET", "/state", "secondary", "primary", SyncVersion, nil, true)
	seed("POST", "/release", "secondary", "primary", SyncVersion, []byte("{}"), true)
	seed("POST", "/release", "primary", "primary", SyncVersion, []byte(`{"a":1}`), true)
	seed("GET", "/state", "secondary", "primary", "1", nil, true)
	seed("GET", "/state", "secondary", "primary", SyncVersion, nil, false)
	f.Add("GET", "/state", "x", "short", "a", "b", SyncVersion, "bad", []byte(nil), false)
	f.Fuzz(func(t *testing.T, method, path, tsText, nonce, from, to, version, sig string, body []byte, sign bool) {
		now := float64(1761400000)
		replay := NewReplay(func() float64 { return now })
		called := false
		handlers := map[[2]string]Handler{
			{"GET", "/state"}:     func([]byte) (int, []byte, error) { called = true; return 200, []byte(`{}`), nil },
			{"POST", "/release"}:  func([]byte) (int, []byte, error) { called = true; return 200, []byte(`{}`), nil },
			{"POST", "/takeback"}: func([]byte) (int, []byte, error) { called = true; return 200, []byte(`{}`), nil },
		}
		if sign {
			if n, err := strconv.ParseInt(tsText, 10, 64); err == nil {
				sig = SignRequest(secret, method, path, body, n, nonce, from, to)
			}
		}
		req := Request{Method: method, Path: path, ContentLength: len(body), Time: tsText, Sig: sig, Nonce: nonce, From: from, To: to, Version: version, Body: body}
		rep := Serve(secret, "primary", handlers, replay, req)
		switch rep.Status {
		case 200, 403, 404, 413, 500:
		default:
			t.Fatalf("status %d for %+v", rep.Status, req)
		}
		if called && !sign {
			t.Fatalf("the handler ran for an unsigned request: %+v", req)
		}
		if rep.Status == 200 && (rep.Sig == "" || rep.From != "primary") {
			t.Fatalf("a 200 without a signature or the responder role: %+v", rep)
		}
	})
}

// FuzzPeerRaw: the peer's answer (an untrusted body) is decoded in order and bounded; nothing panics and a nil result is the only refusal.
func FuzzPeerRaw(f *testing.F) {
	for _, s := range []string{`{"role": "primary", "vrrp": "MASTER", "ready": true, "hold": false, "reason": "", "phase": "run", "time": 1761400000}`,
		`{"role":"x","unknown":{"a":[1,2,{"b":null}]},"lease":1.5e3}`, `[]`, `null`, `{"a":`, `{"role": "a", "role": "b"}`, ``} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _ = peerRaw(b) })
}
