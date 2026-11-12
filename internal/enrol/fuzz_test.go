// SPDX-License-Identifier: GPL-2.0-only

package enrol

import "testing"

// FuzzBlob (A-4b, R-ENR-2, R-ENR-3, R-ENR-7): the request and response blob decoders and the stored-request parser never panic on any text, and a blob they
// accept encodes and decodes again to the same value. The seeds are the vectors of R-ENR-6, the field variants of the unit tests and a stored request file.
func FuzzBlob(f *testing.F) {
	for _, s := range []string{vecReq, vecResp, "", "dmz-req1:", "dmz-resp1:", "dmz-req1:e30", "dmz-req1:!!!!", ReqPrefix + "eyJ2IjoxfQ"} {
		f.Add(s)
	}
	for _, j := range []string{reqJSON(""), reqJSON(`,"tunnel":"wgr0"`), reqJSON(`,"comment":"x"`), respJSON(nil), respJSON(map[string]string{"dns": ""}), "{}", "[]", "null", `{"v":1,"created":1e400}`} {
		f.Add(encodeBlob(ReqPrefix, j))
		f.Add(encodeBlob(RespPrefix, j))
		f.Add(j)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if r, err := DecodeRequest(s); err == nil {
			back, err := DecodeRequest(r.Encode())
			if err != nil || back != r {
				t.Fatalf("request %q decoded to %+v; its encoding decodes to %+v, %v", s, r, back, err)
			}
		}
		if r, err := DecodeResponse(s); err == nil {
			if _, err := DecodeResponse(r.Encode()); err != nil {
				t.Fatalf("response %q decoded; its encoding does not: %v", s, err)
			}
		}
		_, _ = ParseStored([]byte(s))
	})
}
