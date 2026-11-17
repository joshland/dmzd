// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestJoinAddr_RWEB17_FixedOctetsFollowTheCIDR: the admin types only the octets the network does not fix.
func TestJoinAddr_RWEB17_FixedOctetsFollowTheCIDR(t *testing.T) {
	for _, tc := range []struct {
		name, base, host string
		cidr             bool
		pre, want        string
	}{
		{"a /24", "10.10.0.0/24", "1", true, "10.10.0.", "10.10.0.1/24"},
		{"a /29 fixes three octets", "203.0.113.0/29", "2", true, "203.0.113.", "203.0.113.2/29"},
		{"a /16 types two", "10.10.0.0/16", "0.1", true, "10.10.", "10.10.0.1/16"},
		{"a /8 types three", "10.0.0.0/8", "1.2.3", true, "10.", "10.1.2.3/8"},
		{"no length for a bare address", "10.10.0.0/24", "100", false, "10.10.0.", "10.10.0.100"},
		{"host bits in the base are masked", "10.10.0.7/24", "1", true, "10.10.0.", "10.10.0.1/24"},
		{"no host part", "10.10.0.0/24", "", true, "10.10.0.", ""},
		{"a base that does not parse leaves the host as typed", "ten", "1", true, "", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Prefix(tc.base); got != tc.pre {
				t.Errorf("Prefix(%q) = %q, want %q", tc.base, got, tc.pre)
			}
			if got := JoinAddr(tc.base, tc.host, tc.cidr); got != tc.want {
				t.Errorf("JoinAddr(%q, %q) = %q, want %q", tc.base, tc.host, got, tc.want)
			}
		})
	}
}

// TestExpandPlan_RWEB17: a host field wins, a full field with no host part is kept (the older post shape), and the WAN mode decides
// whether the WAN has an address of its own.
func TestExpandPlan_RWEB17(t *testing.T) {
	p := url.Values{
		"lan_base": {"10.10.0.0/24"}, "lan_address_host": {"1"}, "dhcp_from_host": {"100"}, "dhcp_to": {"10.10.0.199"},
		"wan_base": {"203.0.113.0/29"}, "wan_address_host": {"2"}, "wan_mode": {"static"},
	}
	e := expandPlan(p)
	for k, want := range map[string]string{"lan_address": "10.10.0.1/24", "dhcp_from": "10.10.0.100", "dhcp_to": "10.10.0.199", "wan_address": "203.0.113.2/29"} {
		if got := e.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	p.Set("wan_mode", "dhcp")
	if got := expandPlan(p).Get("wan_address"); got != "dhcp" {
		t.Errorf("wan_address with wan_mode dhcp = %q, want dhcp", got)
	}
	if p.Get("lan_address") != "" {
		t.Error("expandPlan changed the posted values")
	}
}

// planPost is a standalone post written as a network plan: bases once, host parts only.
func planPost() url.Values {
	v := formValues(standalone())
	for _, k := range []string{"wan_address", "lan_address", "dhcp_from", "dhcp_to"} {
		v.Del(k)
	}
	v.Set("wan_mode", "static")
	v.Set("wan_base", "203.0.113.0/29")
	v.Set("wan_address_host", "2")
	v.Set("wan_gateway", "203.0.113.1")
	v.Set("lan_base", "10.10.0.0/24")
	v.Set("lan_address_host", "1")
	v.Set("dhcp_from_host", "100")
	v.Set("dhcp_to_host", "199")
	return v
}

// TestFlow_Plan_RWEB17_JoinedAddressesAreDrafted: a plan post drafts and saves the joined addresses, and the saved file validates.
func TestFlow_Plan_RWEB17_JoinedAddressesAreDrafted(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	rec := f.do(http.MethodPost, "/draft", planPost(), nil)
	body := rec.Body.String()
	if strings.Contains(body, "Not valid yet") || !strings.Contains(body, "Save gateway.yml") {
		t.Fatalf("a valid plan was refused:\n%s", body)
	}
	if f.do(http.MethodPost, "/save", planPost(), nil).Code != http.StatusOK {
		t.Fatal("save failed")
	}
	b, err := os.ReadFile(filepath.Join(f.out, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"address: 203.0.113.2/29", "address: 10.10.0.1/24", "range: 10.10.0.100 - 10.10.0.199"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("saved file lacks %q:\n%s", want, b)
		}
	}
	if msgs := Validate(b); len(msgs) != 0 {
		t.Fatalf("saved file does not validate: %v", msgs)
	}
}

// TestFlow_Plan_RWEB17_ASlash16TypesTwoOctets: on a /16 the host part is two octets, and a one-octet host (which would be a different
// network) is refused with a message, not drafted.
func TestFlow_Plan_RWEB17_ASlash16TypesTwoOctets(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	v := planPost()
	v.Set("lan_base", "10.10.0.0/16")
	v.Set("lan_address_host", "0.1")
	v.Set("dhcp_from_host", "1.100")
	v.Set("dhcp_to_host", "1.199")
	if body := f.do(http.MethodPost, "/draft", v, nil).Body.String(); strings.Contains(body, "Not valid yet") || !strings.Contains(body, "address: 10.10.0.1/16") {
		t.Fatalf("a valid /16 plan was refused:\n%s", body)
	}
	v.Set("lan_address_host", "1")
	if body := f.do(http.MethodPost, "/draft", v, nil).Body.String(); !strings.Contains(body, "Not valid yet") {
		t.Fatalf("a one-octet host on a /16 was drafted:\n%s", body)
	}
}

// TestFlow_Plan_RWEB17_DHCPRangeIsChecked: a range outside the LAN, or in the wrong order, is refused.
func TestFlow_Plan_RWEB17_DHCPRangeIsChecked(t *testing.T) {
	for name, host := range map[string][2]string{"outside": {"100", "300"}, "reversed": {"199", "100"}} {
		f := newFlow(t, 5)
		f.login("testcode")
		v := planPost()
		v.Set("dhcp_from_host", host[0])
		v.Set("dhcp_to_host", host[1])
		if body := f.do(http.MethodPost, "/draft", v, nil).Body.String(); !strings.Contains(body, "Not valid yet") {
			t.Errorf("%s range was drafted", name)
		}
	}
}

// TestPage_RWEB17_PlanBoxAndScript: the form opens with the network plan, each address is a typed-octets input after its network's
// fixed text, and the page's script is served from this origin (CSP script-src 'self').
func TestPage_RWEB17_PlanBoxAndScript(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	rec := f.do(http.MethodGet, "/", nil, nil)
	body := rec.Body.String()
	for _, want := range []string{`<details class="plan" open>`, `name="lan_base"`, `name="lan_address_host"`, `class="pre" data-pre-of="lan_base">10.10.0.</span>`, `name="dhcp_from_host"`, `<script src="/assets/form.js">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the form lacks %q", want)
		}
	}
	js := f.do(http.MethodGet, "/assets/form.js", nil, nil)
	if js.Code != http.StatusOK || !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") || !strings.Contains(js.Body.String(), "'/draft'") {
		t.Fatalf("form.js: %d %q", js.Code, js.Header().Get("Content-Type"))
	}
}

// TestFlow_Plan_RWEB17_SharedWANTakesDHCP: a shared-WAN pair posted with a static WAN choice still drafts a DHCP WAN (R-WEB-6), and the
// shared LAN gateway and the peer are host parts on the LAN.
func TestFlow_Plan_RWEB17_SharedWANTakesDHCP(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	v := formValues(sharedHA())
	for _, k := range []string{"wan_address", "lan_address", "dhcp_from", "dhcp_to", "ha_address", "ha_peer", "vip_lan", "peer_lan"} {
		v.Del(k)
	}
	for k, val := range map[string]string{
		"wan_mode": "static", "lan_base": "10.20.0.0/24", "lan_address_host": "2", "dhcp_from_host": "100", "dhcp_to_host": "199",
		"vip_lan_host": "1", "peer_lan_host": "3", "ha_base": "192.168.255.0/30", "ha_address_host": "1", "ha_peer_host": "2",
	} {
		v.Set(k, val)
	}
	body := f.do(http.MethodPost, "/draft", v, nil).Body.String()
	if strings.Contains(body, "Not valid yet") || !strings.Contains(body, "address: dhcp") || !strings.Contains(body, "peer_lan: 10.20.0.3") {
		t.Fatalf("shared-WAN plan:\n%s", body)
	}
}
