// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// The status file echoes the peer's GET /state answer under peer.state (11.10.3). The formula keeps the answer as the peer sent it, so
// a newer peer's extra keys survive; a rolling upgrade of one node then shows what the other node says. PeerState keeps the answer in the
// order received as Raw, and only the typed fields drive the state machine, so an unknown key can never change a decision.
//
// The peer is trusted for the sync channel only (the HMAC of 11.10.1), but the status file is read by tools and people, so what is kept is
// bounded and plain data: at most rawMaxKeys keys of the top-level object, each key at most rawMaxKey bytes, nesting at most rawMaxDepth, the
// whole echo at most rawMaxSize bytes. A longer or deeper answer keeps the known keys and drops the unknown ones.
const (
	rawMaxKeys  = 32
	rawMaxKey   = 64
	rawMaxDepth = 4
	rawMaxSize  = 4096
)

var knownPeerKeys = map[string]bool{"role": true, "vrrp": true, "ready": true, "hold": true, "reason": true, "phase": true, "syncing": true,
	"wan_holder": true, "lease": true, "time": true}

// decodeOrdered reads a JSON value keeping the order of object keys: objects become obj, arrays []any, numbers int64 or float64.
func decodeOrdered(dec *json.Decoder, depth int) (any, error) {
	if depth > rawMaxDepth {
		return nil, errors.New("too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			var o obj
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				v, err := decodeOrdered(dec, depth+1)
				if err != nil {
					return nil, err
				}
				o = append(o, kv{k, v})
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			if o == nil {
				o = obj{}
			}
			return o, nil
		case '[':
			l := []any{}
			for dec.More() {
				v, err := decodeOrdered(dec, depth+1)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return l, nil
		}
		return nil, errors.New("unexpected delimiter")
	case json.Number:
		s := t.String()
		if !strings.ContainsAny(s, ".eE") {
			if n, err := t.Int64(); err == nil {
				return n, nil
			}
		}
		f, err := t.Float64()
		return f, err
	default: // string, bool, nil
		return tok, nil
	}
}

// peerRaw returns the peer's answer as an ordered object to echo, or nil when it is not a JSON object or does not fit the bounds. With
// too many or too large unknown keys it keeps only the known ones.
func peerRaw(body []byte) obj {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := decodeOrdered(dec, 0)
	if err != nil {
		return nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil
	}
	o, ok := v.(obj)
	if !ok {
		return nil
	}
	fits := len(o) <= rawMaxKeys && len(pyEncode(o)) <= rawMaxSize
	for _, p := range o {
		if len(p.k) > rawMaxKey {
			fits = false
		}
	}
	if fits {
		return o
	}
	var known obj
	for _, p := range o {
		if knownPeerKeys[p.k] {
			known = append(known, p)
		}
	}
	return known
}
