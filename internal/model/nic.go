// SPDX-License-Identifier: GPL-2.0-only

package model

// NIC is a `nic:` block (a declared ethernet link's, or the `performance` default): the features it sets, by configuration key, and the ring
// sizes. An absent key is not set by dmzd.
type NIC struct {
	Set    map[string]bool `json:"set,omitempty"`
	RingRX *int64          `json:"ring_rx,omitempty"`
	RingTX *int64          `json:"ring_tx,omitempty"`
}

// Merge is n with over's keys on top (a link's own block over the performance default); either may be nil.
func (n *NIC) Merge(over *NIC) NIC {
	out := NIC{Set: map[string]bool{}}
	for _, src := range []*NIC{n, over} {
		if src == nil {
			continue
		}
		for k, v := range src.Set {
			out.Set[k] = v
		}
		if src.RingRX != nil {
			out.RingRX = src.RingRX
		}
		if src.RingTX != nil {
			out.RingTX = src.RingTX
		}
	}
	return out
}
