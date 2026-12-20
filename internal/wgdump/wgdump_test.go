// SPDX-License-Identifier: GPL-2.0-only

package wgdump

import (
	"fmt"
	"strings"
	"testing"
)

// TestParse_RAPI38_NoSecrets: both dump forms give the peers' public data and never the private or preshared key.
func TestParse_RAPI38_NoSecrets(t *testing.T) {
	one := "PRIVKEY=\tPUBKEY=\t51820\toff\n" +
		"PEER1=\tPSK1=\t198.51.100.7:4500\t10.9.0.2/32\t1797700000\t100\t200\t25\n" +
		"PEER2=\t(none)\t(none)\t10.9.0.3/32,192.168.50.0/24\t0\t0\t0\toff\n"
	ifc, peers := Parse(one)
	if ifc.PublicKey != "PUBKEY=" || ifc.ListenPort != "51820" || len(peers) != 2 {
		t.Fatalf("one: %+v %+v", ifc, peers)
	}
	if p := peers[0]; p.PublicKey != "PEER1=" || p.Endpoint != "198.51.100.7:4500" || p.Handshake != 1797700000 || p.Rx != 100 || p.Tx != 200 {
		t.Errorf("peer 1: %+v", p)
	}
	if p := peers[1]; p.Endpoint != "" || p.AllowedIPs != "10.9.0.3/32,192.168.50.0/24" {
		t.Errorf("peer 2: %+v", p)
	}
	all := ParseAll("wg0\tPRIVKEY=\tPUBKEY=\t51820\toff\n" + "wg0\tPEER1=\tPSK1=\t198.51.100.7:4500\t10.9.0.2/32\t1797700000\t100\t200\t25\n")
	if len(all) != 1 || all[0].Iface != "wg0" || all[0].PublicKey != "PEER1=" || all[0].Rx != 100 {
		t.Fatalf("all: %+v", all)
	}
	for _, s := range []string{fmt.Sprintf("%+v %+v", ifc, peers), fmt.Sprintf("%+v", all)} {
		if strings.Contains(s, "PRIVKEY") || strings.Contains(s, "PSK1") {
			t.Errorf("a secret kept: %s", s)
		}
	}
}
