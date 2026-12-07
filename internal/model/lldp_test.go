// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestLLDPLinks_RLINK16_NamesTheReceivingInterfaces: the interfaces networkd receives LLDP on, by the renderer's own rule (R-LINK-14): physical wan, lan and
// ha links by their own or inherited key, and the declared ethernet links no interface carries only by the top-level default; none without the key.
func TestLLDPLinks_RLINK16_NamesTheReceivingInterfaces(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-bond-bridge.yml")
	if err != nil {
		t.Fatal(err)
	}
	edit := func(top, wan string) *Model {
		s := "schema_version: 2\n" + strings.Replace(string(b), "hostname: fw-a\n", "hostname: fw-a\n"+top, 1)
		s = strings.Replace(s, "  - {name: br0,", "  - {name: eth-a, kind: ethernet, match: {mac: \"aa:bb:cc:dd:ee:13\"}}\n  - {name: br0,", 1)
		s = strings.Replace(s, "  name: wan0\n", "  name: wan0\n"+wan, 1)
		doc, err := config.Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		m, err := Resolve(doc)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct {
		name, top, wan string
		want           []string
	}{
		{"off", "", "", nil},
		{"top-level default", "lldp: {enabled: true}\n", "", []string{"wan0", "eth-x", "eth-a"}}, // the LAN sits on the VLAN v20: no LLDP
		{"the WAN opts out", "lldp: {enabled: true}\n", "  lldp: {enabled: false}\n", []string{"eth-x", "eth-a"}},
		{"only the WAN", "", "  lldp: {enabled: true}\n", []string{"wan0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := edit(tc.top, tc.wan).LLDPLinks(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%v, want %v", got, tc.want)
			}
		})
	}
}
