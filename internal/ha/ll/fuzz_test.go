// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"testing"
)

// FuzzDecode (A-4b, S-3, R-SW-36): a datagram of the link-local channel never panics the decoder, and a frame it accepts is one that was signed with the key:
// the frame carries the signature that sign computes for its fields. The seeds are signed hello, heartbeat and pairing frames.
func FuzzDecode(f *testing.F) {
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, fr := range []Frame{
		{Kind: KindHello, Node: "a", Pair: "51", Iface: "lan0", Boot: 7, Seq: 1, TS: 1761400000, Pub: "AAAA"},
		{Kind: KindHeartbeat, Node: "b", Pair: "51", Iface: "lan0", Boot: 7, Seq: 2, TS: 1761400001},
		{Kind: KindPairCommit, Node: "a", Pair: "51", Iface: "lan0", Boot: 7, Seq: 3, TS: 1761400002, PV: 2, Com: "00"},
	} {
		f.Add(Encode(key, fr))
	}
	f.Add([]byte(`{"v":1,"kind":"hb","sig":""}`))
	f.Add([]byte(`{"v":1,"kind":"pc","pv":99}`))
	f.Add([]byte(`[]`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := Decode(key, b)
		if err != nil {
			return
		}
		if sign(key, fr) != fr.Sig {
			t.Fatalf("an accepted frame does not re-sign to its own signature: %+v", fr)
		}
	})
}
