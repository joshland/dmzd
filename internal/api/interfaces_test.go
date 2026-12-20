// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-API-29: GET /v1/interfaces lists the node's interfaces with what the document makes of them, the configured ones first, never the loopback.
func TestInterfaces_RAPI29_RolesAndOrder(t *testing.T) {
	s, _ := newService(t)
	run := &apply.FakeRunner{}
	run.On(`^ip -j addr show$`, apply.Result{Stdout: `[
	 {"ifname":"lo","link_type":"loopback","operstate":"UNKNOWN","addr_info":[{"local":"127.0.0.1","prefixlen":8}]},
	 {"ifname":"eth9","address":"aa:bb:cc:dd:ee:09","operstate":"DOWN","mtu":1500,"addr_info":[]},
	 {"ifname":"lan0","address":"aa:bb:cc:dd:ee:02","operstate":"UP","mtu":1500,"addr_info":[{"local":"10.10.0.1","prefixlen":24}]},
	 {"ifname":"wan0","address":"aa:bb:cc:dd:ee:01","operstate":"UP","mtu":1500,"addr_info":[{"local":"203.0.113.2","prefixlen":29}]}]`})
	s.StatusRunner = run
	code, out := call(t, Handler(s), "GET", InterfacesPath, "")
	b, _ := json.Marshal(out["interfaces"])
	var got []InterfaceView
	_ = json.Unmarshal(b, &got)
	if code != 200 || len(got) != 3 {
		t.Fatalf("%d %v", code, out)
	}
	tests := []struct{ name, role, state, addr string }{
		{"wan0", "WAN", "up", "203.0.113.2/29"},
		{"lan0", "zone ", "up", "10.10.0.1/24"}, // Q-WEB-20 point 1
		{"eth9", "", "down", ""},
	}
	for i, tc := range tests {
		g := got[i]
		if g.Name != tc.name || !strings.HasPrefix(g.Role, tc.role) || (tc.role == "" && g.Role != "") || g.State != tc.state || (tc.addr != "" && (len(g.Addresses) != 1 || g.Addresses[0] != tc.addr)) {
			t.Errorf("%d: %+v, want %+v", i, g, tc)
		}
	}
	if needScope("GET", InterfacesPath) != "read" {
		t.Error("GET /v1/interfaces needs more than read")
	}
}

// R-API-29: the Node tab's WAN section is a home section an admin may change and an apply user may not; the review says so before anything is applied.
func TestHome_RAPI29_WanNeedsAdmin(t *testing.T) {
	s, _ := newService(t)
	v, err := s.Home()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.Sections["wan"]; !ok {
		t.Fatal("GET /v1/home has no wan section")
	}
	var wan map[string]any
	_ = json.Unmarshal(v.Sections["wan"], &wan)
	wan["gateway"] = "203.0.113.6"
	nb, _ := json.Marshal(wan)
	req := HomePlanRequest{Base: v.Base, Sections: map[string]json.RawMessage{"wan": nb}}
	tests := []struct {
		scope   string
		refused bool
	}{{"apply", true}, {"admin", false}}
	for _, tc := range tests {
		ctx := context.WithValue(context.Background(), scopeKey{}, tc.scope)
		_, cp, err := s.HomePlan(ctx, req)
		var nw *NodeWriteError
		if got := errors.As(err, &nw); got != tc.refused {
			t.Errorf("%s: err %v, refused %v, want %v", tc.scope, err, got, tc.refused)
		}
		if !tc.refused && (err != nil || cp == nil) {
			t.Errorf("%s: %v", tc.scope, err)
		}
	}
}
