// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRangeCIDRs(t *testing.T) {
	for _, tc := range []struct{ lo, hi, want string }{
		{"10.0.0.0", "10.0.0.255", "10.0.0.0/24"},
		{"10.0.0.5", "10.0.0.5", "10.0.0.5/32"},
		{"10.0.0.5", "10.0.0.9", "10.0.0.5/32 10.0.0.6/31 10.0.0.8/31"},
		{"10.0.0.1", "10.0.0.14", "10.0.0.1/32 10.0.0.2/31 10.0.0.4/30 10.0.0.8/30 10.0.0.12/31 10.0.0.14/32"},
		{"192.168.0.0", "192.168.3.255", "192.168.0.0/22"},
		{"0.0.0.0", "255.255.255.255", "0.0.0.0/0"},
		{"255.255.255.254", "255.255.255.255", "255.255.255.254/31"},
	} {
		var got []string
		for _, p := range RangeCIDRs(netip.MustParseAddr(tc.lo), netip.MustParseAddr(tc.hi)) {
			got = append(got, p.String())
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s-%s: got %v, want %s", tc.lo, tc.hi, got, tc.want)
		}
	}
}

func TestRangeCoversExactly(t *testing.T) {
	for lo := 0; lo < 40; lo += 3 {
		for hi := lo; hi < 70; hi += 7 {
			l, h := netip.AddrFrom4([4]byte{10, 0, 0, byte(lo)}), netip.AddrFrom4([4]byte{10, 0, 0, byte(hi)})
			count := 0
			for _, p := range RangeCIDRs(l, h) {
				count += 1 << (32 - p.Bits())
				if p.Addr().Compare(l) < 0 || p.Addr().Compare(h) > 0 {
					t.Errorf("%v-%v: %v outside the range", l, h, p)
				}
			}
			if count != hi-lo+1 {
				t.Errorf("%v-%v covers %d addresses, want %d", l, h, count, hi-lo+1)
			}
		}
	}
}

func TestParseNet4Range(t *testing.T) {
	for _, tc := range []struct {
		in, errHas string
		n          int
	}{
		{"10.0.0.0/24", "", 1}, {"10.0.0.5-10.0.0.9", "", 3}, {"10.0.0.5 - 10.0.0.9", "", 3},
		{"10.0.0.9-10.0.0.5", "starts after", 0}, {"10.0.0.5-banana", "two IPv4 addresses", 0}, {"::1-::5", "two IPv4 addresses", 0},
	} {
		got, e := ParseNet4Range(tc.in, false)
		if (tc.errHas == "") != (e == "") || !strings.Contains(e, tc.errHas) || len(got) != tc.n {
			t.Errorf("%q: %v %q", tc.in, got, e)
		}
	}
}

func TestForwardPorts(t *testing.T) {
	for _, tc := range []struct {
		in     any
		lo, hi int64
		ok     bool
	}{
		{int64(443), 443, 0, true}, {int64(0), 0, 0, false}, {int64(70000), 70000, 0, false}, {"8000-8010", 8000, 8010, true},
		{"8000 - 8010", 8000, 8010, true}, {"8010-8000", 0, 0, false}, {"8000-8000", 0, 0, false}, {"0-5", 0, 0, false}, {"80", 0, 0, false}, {true, 0, 0, false},
	} {
		lo, hi, ok := ForwardPorts(tc.in)
		if lo != tc.lo || hi != tc.hi || ok != tc.ok {
			t.Errorf("%v: %d %d %v", tc.in, lo, hi, ok)
		}
	}
}
