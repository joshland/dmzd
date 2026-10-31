// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestBlobEncoding_RENR1: a blob is the prefix plus the base64url (no padding) of the compact JSON with sorted keys and ASCII-only escapes.
// The request is built as a literal so that characters the field rules refuse (tab, newline) still exercise the encoder.
// R-ENR-1
func TestBlobEncoding_RENR1(t *testing.T) {
	cases := []struct {
		name, comment, wantJSON string
	}{
		{"plain", "my laptop", `"my laptop"`},
		{"quote and backslash", `a"b\c`, `"a\"b\\c"`},
		{"short escapes", "t\tn\nr\rb\bf\f", `"t\tn\nr\rb\bf\f"`},
		{"other controls as \\u", "\x01\x1f\x7f", `"\u0001\u001f\u007f"`},
		{"not escaped: slash lt gt amp", "/<>&", `"/<>&"`},
		{"non-ascii as lower-case \\u", "\u00e9\u20ac", `"\u00e9\u20ac"`},
		{"non-BMP as a surrogate pair", "\U0001F600", `"\ud83d\ude00"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Request{Name: "a1", PublicKey: keyA, Created: 1700000000, Comment: c.comment}
			blob := r.Encode()
			if !strings.HasPrefix(blob, ReqPrefix) || ReqPrefix != "dmz-req1:" {
				t.Fatalf("prefix: %s", blob)
			}
			body := strings.TrimPrefix(blob, ReqPrefix)
			if strings.ContainsAny(body, "=+/\n ") {
				t.Errorf("body is not unpadded base64url: %s", body)
			}
			raw, err := base64.RawURLEncoding.DecodeString(body)
			if err != nil {
				t.Fatal(err)
			}
			want := `{"comment":` + c.wantJSON + `,"created":1700000000,"name":"a1","public_key":"` + keyA + `","v":1}`
			if string(raw) != want {
				t.Errorf("json\n got %s\nwant %s", raw, want)
			}
		})
	}
	// the response prefix, and a no-tunnel request has no tunnel key
	resp := Response{}
	if !strings.HasPrefix(resp.Encode(), "dmz-resp1:") || RespPrefix != "dmz-resp1:" {
		t.Errorf("response prefix %s", resp.Encode())
	}
}
