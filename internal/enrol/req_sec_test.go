// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"strings"
	"testing"
)

// R-SEC-4. TestSEC_RSEC4_CommentPrintableOnly: a comment of control, escape, DEL or C1 characters, or over 200 characters, is refused when a request is
// made and when a blob is decoded; a blob over 16 KiB is refused.
func TestSEC_RSEC4_CommentPrintableOnly(t *testing.T) {
	bad := []struct{ name, comment string }{
		{"osc escape", "\x1b]0;pwned\x07"},
		{"csi escape", "a\x1b[2Jb"},
		{"carriage return", "cr\rhere"},
		{"nul", "nul\x00"},
		{"del", "del\x7f"},
		{"c1", "c1\u009b"},
		{"201 characters", strings.Repeat("x", 201)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewRequest("alice", keyA, "", tc.comment, 1); err == nil {
				t.Errorf("NewRequest accepted %q", tc.comment)
			}
			blob := ReqPrefix + enc(`{"created":1,"name":"alice","public_key":"`+keyA+`","v":1,"comment":`+jsonQuote(tc.comment)+`}`)
			if _, err := DecodeRequest(blob); err == nil {
				t.Errorf("DecodeRequest accepted %q", tc.comment)
			}
		})
	}
	r, err := NewRequest("alice", keyA, "", "Anna's laptop, Zürich", 1)
	if err != nil || r.Comment != "Anna's laptop, Zürich" {
		t.Errorf("a printable comment is refused: %+v %v", r, err)
	}
	if _, err := DecodeRequest(ReqPrefix + strings.Repeat("A", MaxBlob)); err == nil {
		t.Error("a blob of 16 KiB plus the prefix is accepted")
	}
}

// R-SEC-5. TestSEC_RSEC5_NamesRejectTrailingNewline: the enrolment name validators match the whole string.
func TestSEC_RSEC5_NamesRejectTrailingNewline(t *testing.T) {
	tests := []struct {
		name string
		fn   func(string) (string, error)
		ok   string
	}{
		{"name", ValidateName, "alice"},
		{"tunnel", ValidateTunnel, "wgr0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.fn(tc.ok); err != nil {
				t.Fatalf("%q refused: %v", tc.ok, err)
			}
			if _, err := tc.fn(tc.ok + "\n"); err == nil {
				t.Errorf("%q accepted", tc.ok+"\n")
			}
		})
	}
}

// R-SEC-18. TestSEC_RSEC18_FutureCreatedCountsFromNow: a future `created` is clamped to the import time on store and on load, a past value is kept,
// and the seven-day expiry then holds.
func TestSEC_RSEC18_FutureCreatedCountsFromNow(t *testing.T) {
	const at = 5000
	r := ClampCreated(Request{Name: "alice", Created: 1_000_000_000_000}, at)
	if r.Created != at {
		t.Errorf("future created %d, want %d", r.Created, at)
	}
	if !Expired(r, at+RequestTTL+1) || Expired(r, at+RequestTTL) {
		t.Error("the clamped request does not expire seven days after the import")
	}
	if got := ClampCreated(Request{Created: 100}, at).Created; got != 100 {
		t.Errorf("past created changed to %d", got)
	}
	_, m := loadExample(t, "gateway-ha-vpn.yml")
	st := newStore()
	if _, _, err := StoreRequest(st, m, mustReq(t, "future", strings.Repeat("C", 43)+"=", "", at+99999), at); err != nil {
		t.Fatal(err)
	}
	if back, err := LoadRequest(st, "future", at, false); err != nil || back.Created != at {
		t.Errorf("loaded %+v %v", back, err)
	}
	// a file that was stored with a future value (before the clamp existed) is clamped on load
	st.files["old"] = []byte(`{"v": 1, "name": "old", "public_key": "` + strings.Repeat("D", 43) + `=", "created": 99999999}`)
	if back, err := LoadRequest(st, "old", at, false); err != nil || back.Created != at {
		t.Errorf("loaded stale future %+v %v", back, err)
	}
}
