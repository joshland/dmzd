// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// Q-WEB-16, R-API-28: the node keys a page edit changes, and the scope each needs: the hostname apply, the WAN admin, the rest root only. The shared part
// of ha (R-CFG-66: vip, vrid) is no node key.
func TestNodeChanges_RAPI28_KeysAndTheirScope(t *testing.T) {
	b, err := os.ReadFile("../../examples/vip-ha/node-a.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	tests := []struct {
		name  string
		from  string
		to    string
		want  []string
		scope string
	}{
		{"nothing", "", "", nil, ""},
		{"the hostname", "hostname: ", "hostname: x", []string{"hostname"}, "apply"},
		{"a full hostname", "hostname: fw-a", "hostname: gw1.example.net", []string{"hostname"}, "apply"},
		{"the prompt (R-CFG-65)", "hostname: ", "prompt: full\nhostname: ", []string{"prompt"}, "apply"},
		{"the WAN gateway", "gateway: 203.0.113.1", "gateway: 203.0.113.6", []string{"wan"}, "admin"},
		{"the VRRP id is shared (R-CFG-66)", "vrid: 10", "vrid: 11", nil, ""},
		{"a LAN address", "address: 10.20.0.2/24", "address: 10.20.0.4/24", []string{"lan"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			to := doc
			if tc.from != "" {
				if !strings.Contains(doc, tc.from) {
					t.Fatalf("the example lacks %q", tc.from)
				}
				to = strings.Replace(doc, tc.from, tc.to, 1)
			}
			got, err := NodeChanges([]byte(doc), []byte(to))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("NodeChanges = %v, want %v", got, tc.want)
			}
			if len(got) == 1 && nodeKeyScope(got[0]) != tc.scope {
				t.Errorf("scope of %s = %q, want %q", got[0], nodeKeyScope(got[0]), tc.scope)
			}
		})
	}
	vip := strings.Index(doc, "  vip:")
	if vip < 0 {
		t.Fatal("the example has no ha.vip")
	}
	end := strings.Index(doc[vip+7:], "\n  ") + vip + 7
	moved := doc[:vip] + strings.Replace(doc[vip:end+1], ".1", ".5", 1) + doc[end+1:]
	if got, _ := NodeChanges([]byte(doc), []byte(moved)); got != nil {
		t.Errorf("a VIP moved is a shared change (R-CFG-66), no node key: %v", got)
	}
}
