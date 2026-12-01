// SPDX-License-Identifier: GPL-2.0-only

package selftest

import (
	"errors"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

const leakEntry = "ipv4     2 udp      17 29 src=10.10.0.50 dst=198.51.100.7 sport=51820 dport=51820 [UNREPLIED] src=198.51.100.7 dst=10.10.0.50 sport=51820 dport=51820 mark=0 use=1\n"
const natedEntry = "ipv4     2 udp      17 29 src=10.10.0.51 dst=198.51.100.7 sport=4000 dport=53 src=198.51.100.7 dst=203.0.113.2 sport=53 dport=4000 mark=0 use=1\n"

// R-NAT-10, R-CLI-45. TestNatLoaded_RNAT10_LooksAtTheLiveTable: nat.loaded no longer passes on the rule alone (report-84: the rule was there and a flow left
// un-NATed). A live entry that leaves the WAN from a LAN source without NAT fails the check, naming the flow and the fix; NATed entries pass; the nat_leak
// counter is reported; without conntrack the table is not checked and the check passes on the rule; an unreadable table fails.
func TestNatLoaded_RNAT10_LooksAtTheLiveTable(t *testing.T) {
	route := apply.Result{Stdout: `[{"dst":"198.51.100.7","gateway":"203.0.113.1","dev":"wan0"}]`}
	withCounter := strings.Replace(nftJSON, `{"table":{"name":"dmz"}},`, `{"table":{"name":"dmz"}},{"counter":{"name":"nat_leak","packets":3,"bytes":90}},`, 1)
	for _, tc := range []struct {
		name  string
		table apply.Result
		nft   string
		want  Outcome
		in    []string
	}{
		{"NATed only", apply.Result{Stdout: natedEntry}, nftJSON, Pass, []string{"no conntrack entry leaves wan0 without NAT"}},
		{"an entry without NAT", apply.Result{Stdout: natedEntry + leakEntry}, nftJSON, Fail,
			[]string{"1 conntrack entries leave wan0 with a LAN source and no NAT: udp 10.10.0.50:51820 -> 198.51.100.7:51820", "dmzctl conn nat-heal"}},
		{"counter", apply.Result{Stdout: natedEntry}, withCounter, Pass, []string{"the guard dropped 3 packets"}},
		{"no conntrack", apply.Result{Err: errors.New("not found")}, nftJSON, Pass, []string{"conntrack is not installed"}},
		{"unreadable", apply.Result{Code: 1, Stderr: "Operation not permitted"}, nftJSON, Fail, []string{"cannot be read", "Operation not permitted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newBox(t, standalone())
			x.run.On(`^nft -j list table inet dmz$`, apply.Result{Stdout: tc.nft})
			x.run.On(`^conntrack -L -o extended$`, tc.table)
			x.run.On(`^ip -j route get `, route)
			r := one(t, x, "nat.loaded")
			if r.Outcome != tc.want {
				t.Errorf("%s %q, want %s", r.Outcome, r.Text, tc.want)
			}
			for _, w := range tc.in {
				if !strings.Contains(r.Text, w) {
					t.Errorf("%q lacks %q", r.Text, w)
				}
			}
		})
	}
}
