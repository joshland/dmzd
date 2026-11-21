// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// docWith is a small gateway.yml shape: one LAN zone with a DHCP range and extra sections appended.
func docWith(rng, extra string) string {
	return "schema_version: 2\nhostname: fw\nwan:\n  address: 203.0.113.2/29\n  gateway: 203.0.113.1\nlan:\n  address: 10.76.2.1/24\n  name: lan0\n  dhcp:\n    enabled: true\n    range: " + rng + "\n" + extra
}

// R-WEB-51 (a): the 10.76.2.11 case and each static source.
func TestChecks_RWEB51_DHCPOverlapSources(t *testing.T) {
	cases := []struct {
		name, rng, extra string
		want             string // the address named, "" for no finding
	}{
		{"bgp neighbour", "10.76.2.1 - 10.76.2.99", "routing:\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: n1, address: 10.76.2.11, asn: 64513}\n", "10.76.2.11"},
		{"route next hop", "10.76.2.50 - 10.76.2.99", "routes:\n  - {to: 192.168.9.0/24, via: 10.76.2.60}\n", "10.76.2.60"},
		{"route gateway key", "10.76.2.50 - 10.76.2.99", "routes:\n  - {to: 192.168.9.0/24, gateway: 10.76.2.70}\n", "10.76.2.70"},
		{"reservation", "10.76.2.50 - 10.76.2.99", "  # reservation below\n", ""},
		{"node own address", "10.76.2.1 - 10.76.2.99", "", "10.76.2.1"},
		{"vip", "10.76.2.200 - 10.76.2.250", "ha:\n  enabled: true\n  vip: {lan: 10.76.2.210/24}\n", "10.76.2.210"},
		{"outside the range", "10.76.2.100 - 10.76.2.199", "routing:\n  bgp:\n    enabled: true\n    neighbors:\n      - {name: n1, address: 10.76.2.11}\n", ""},
		{"disabled dhcp", "10.76.2.1 - 10.76.2.99", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := docWith(tc.rng, tc.extra)
			if tc.name == "disabled dhcp" {
				text = strings.Replace(text, "enabled: true", "enabled: false", 1)
			}
			got := DHCPOverlap(text)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("false positive: %+v", got)
				}
				return
			}
			found := false
			for _, f := range got {
				if f.Addr == tc.want {
					found = true
					if f.Kind != KindDHCPOverlap || f.Cause == "" || f.Fix == "" || f.Warning {
						t.Errorf("finding is incomplete: %+v", f)
					}
				}
			}
			if !found {
				t.Fatalf("%s not found in %+v", tc.want, got)
			}
		})
	}
}

func TestChecks_RWEB51_DHCPReservationInsideTheRange(t *testing.T) {
	text := "lan:\n  - name: office\n    address: 10.20.0.1/24\n    dhcp:\n      enabled: true\n      range: 10.20.0.10 - 10.20.0.199\n      reservations:\n        - {hostname: printer, mac: \"aa:bb:cc:00:00:01\", ip: 10.20.0.20}\n"
	got := DHCPOverlap(text)
	if len(got) != 1 || got[0].Addr != "10.20.0.20" || !strings.Contains(got[0].Cause, "reservation") {
		t.Fatalf("%+v", got)
	}
}

type fakePinger struct {
	answers map[string]bool
	err     error
	asked   []string
}

func (p *fakePinger) Ping(a netip.Addr) (bool, error) {
	p.asked = append(p.asked, a.String())
	return p.answers[a.String()], p.err
}

func TestChecks_RWEB51_AddressInUse(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	got := AddressInUse(addrs, &fakePinger{answers: map[string]bool{"10.0.0.2": true}})
	if len(got) != 1 || got[0].Addr != "10.0.0.2" || got[0].Warning || got[0].Kind != KindAddressInUse || got[0].Fix == "" {
		t.Fatalf("%+v", got)
	}
	if got := AddressInUse(addrs, &fakePinger{}); len(got) != 0 {
		t.Errorf("nothing answers: %+v", got)
	}
	for name, p := range map[string]Pinger{"no pinger": nil, "ping fails": &fakePinger{err: errors.New("network is unreachable")}} {
		got := AddressInUse(addrs, p)
		if len(got) != 1 || !got[0].Warning || len(Blocking(got, func(string) bool { return false })) != 0 {
			t.Errorf("%s: a ping that cannot be sent is a warning, never a refusal: %+v", name, got)
		}
	}
}

func TestChecks_RWEB51_RunnerPinger(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.9")
	for _, tc := range []struct {
		name string
		res  apply.Result
		ans  bool
		err  bool
	}{
		{"answered", apply.Result{Code: 0}, true, false},
		{"silent", apply.Result{Code: 1}, false, false},
		{"cannot send", apply.Result{Code: 2, Stderr: "connect: Network is unreachable"}, false, true},
		{"no ping binary", apply.Result{Err: errors.New("not found")}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &apply.FakeRunner{Default: tc.res}
			ans, err := RunnerPinger{R: r}.Ping(a)
			if ans != tc.ans || (err != nil) != tc.err {
				t.Fatalf("ans=%v err=%v", ans, err)
			}
			if len(r.Log) != 1 || r.Log[0] != "ping -c1 -W1 10.0.0.9" {
				t.Errorf("command: %v", r.Log)
			}
		})
	}
}

// validOverlapDoc is a valid file whose DHCP range (10.10.0.100 - 10.10.0.253) contains the next hop of a route.
func validOverlapDoc(t *testing.T) string {
	t.Helper()
	text := deviceYAML(t, nil)
	text += "routes:\n  - {to: 192.168.9.0/24, via: 10.10.0.150}\n"
	if m := Validate([]byte(text)); len(m) > 0 {
		t.Fatalf("the test document is not valid: %v\n%s", m, text)
	}
	return text
}

// overlapFlow is a logged-in enforced server at the review with a DHCP range that contains a BGP neighbour.
func overlapFlow(t *testing.T) *flow {
	t.Helper()
	f := newEnforced(t)
	f.deviceDone()
	f.s.edit.YAML = validOverlapDoc(t)
	f.s.edit.YAMLConv = f.s.edit.YAML
	f.s.flow.Complete(StepImport)
	for _, a := range WalkAreas {
		_ = f.s.flow.SetAnswer(a, AnswerAccepted)
	}
	f.s.flow.Complete(StepWalk)
	return f
}

// R-WEB-51: the review blocks without the override, allows with it, and the override is logged with the name and the address.
func TestChecks_RWEB51_ReviewBlocksUnlessOverridden(t *testing.T) {
	f := overlapFlow(t)
	act, home := openAct(t)
	f.s.opt.Activity = act
	logOf := func() string { return logText(t, home) }
	rec := f.do(http.MethodGet, "/review", nil, nil)
	if !strings.Contains(rec.Body.String(), "10.10.0.150") || !strings.Contains(rec.Body.String(), "override: dhcp-overlap") {
		t.Fatalf("the review does not show the finding and the override:\n%s", rec.Body.String())
	}
	rec = f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !strings.Contains(rec.Body.String(), "Refused (dhcp-overlap)") || f.s.flow.Done(StepReview) {
		t.Fatalf("the ending was not refused: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(f.out, "gateway.yml")); err == nil {
		t.Fatal("a file was written despite the refusal")
	}
	rec = f.do(http.MethodPost, "/flow/override", url.Values{"override": {"dhcp-overlap"}, "back": {"/review"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("override: %d", rec.Code)
	}
	if !strings.Contains(logOf(), "override name=dhcp-overlap addr=10.10.0.150 state=on") {
		t.Errorf("the override is not logged:\n%s", logOf())
	}
	if strings.Contains(logOf(), "routing:") {
		t.Error("the log holds file content")
	}
	rec = f.do(http.MethodGet, "/review", nil, nil)
	if !strings.Contains(rec.Body.String(), "Overridden by you: override: dhcp-overlap") {
		t.Errorf("the review does not show the override")
	}
	rec = f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !f.s.flow.Done(StepReview) {
		t.Fatalf("the ending is still refused with the override: %s", rec.Body.String())
	}
}

func TestChecks_RWEB51_UnknownOverrideRefused(t *testing.T) {
	f := overlapFlow(t)
	rec := f.do(http.MethodPost, "/flow/override", url.Values{"override": {"everything"}}, nil)
	if rec.Code != http.StatusBadRequest || f.s.flow.Overridden("everything") {
		t.Fatalf("%d", rec.Code)
	}
}

func TestChecks_RWEB51_WalkShowsFindingsInDHCPAndRouting(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	f.s.edit.YAML = docWith("10.76.2.1 - 10.76.2.99", "routing:\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: n1, address: 10.76.2.11, asn: 64513}\n")
	f.s.flow.Complete(StepImport)
	_ = f.s.flow.SetAnswer(AreaInterfaces, AnswerAccepted)
	rec := f.do(http.MethodGet, "/walk?area=dhcp", nil, nil)
	if !strings.Contains(rec.Body.String(), "10.76.2.11") {
		t.Errorf("the DHCP area does not show the finding:\n%s", rec.Body.String())
	}
}

func TestChecks_RWEB51_AddressInUseBlocksAndWarns(t *testing.T) {
	f := overlapFlow(t)
	f.s.edit.YAML = deviceYAML(t, nil)
	f.s.opt.Pinger = &fakePinger{answers: map[string]bool{"10.10.0.1": true}}
	rec := f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !strings.Contains(rec.Body.String(), "Refused (address-in-use)") {
		t.Fatalf("an answering address was not refused:\n%s", rec.Body.String())
	}
	_ = f.s.flow.SetOverride(KindAddressInUse, true)
	f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !f.s.flow.Done(StepReview) {
		t.Fatal("the override did not allow the ending")
	}
	g := overlapFlow(t) // no pinger: a warning, not a refusal
	g.s.edit.YAML = deviceYAML(t, nil)
	rec = g.do(http.MethodGet, "/review", nil, nil)
	if !strings.Contains(rec.Body.String(), "could not be checked by ping") {
		t.Error("no warning without a pinger")
	}
	g.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !g.s.flow.Done(StepReview) {
		t.Error("a warning refused the ending")
	}
}

// R-WEB-47: the page offers the HA link as a NIC or a VLAN on the LAN NIC and says the shared-NIC risk.
func TestForm_RWEB47_HAVLANOptionAndRisk(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	body := f.do(http.MethodGet, "/", nil, nil).Body.String()
	for _, w := range []string{`name="ha_kind"`, "a dedicated NIC", "a VLAN on the LAN NIC", `name="ha_vlan"`, `value="99"`, "heartbeat is lost with the LAN"} {
		if !strings.Contains(body, w) {
			t.Errorf("the form lacks %q", w)
		}
	}
}

func TestForm_RWEB47_PostedVLANLinkDraftsAndCompletesStep1(t *testing.T) {
	f := newEnforced(t)
	v := formValues(vipHA())
	v.Set("ha_kind", "vlan")
	v.Set("ha_vlan", "99")
	v.Set("lan_vlan", "10")
	v.Set("ha_mac", "")
	body := f.do(http.MethodPost, "/draft", v, nil).Body.String()
	if !f.s.flow.Done(StepDevice) || !strings.Contains(body, "link: v99") {
		t.Fatalf("a VLAN HA link did not complete step 1:\n%.2500s", body)
	}
	if !strings.Contains(body, "id: 99") {
		t.Errorf("the VLAN device is not rendered:\n%.2500s", body)
	}
}

func TestForm_RWEB47_VLANWithoutAnIdDoesNotComplete(t *testing.T) {
	f := newEnforced(t)
	v := formValues(vipHA())
	v.Set("ha_kind", "vlan")
	v.Set("ha_vlan", "")
	v.Set("lan_vlan", "10")
	f.do(http.MethodPost, "/draft", v, nil)
	if f.s.flow.Done(StepDevice) {
		t.Fatal("step 1 completed for a pair with an unusable HA link")
	}
}

func TestForm_RWEB47_PairWithoutAnHALinkDoesNotComplete(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		want bool // refused
	}{
		{"pair, no interface", "ha:\n  enabled: true\n  role: primary\n", true},
		{"pair, empty interface", "ha:\n  enabled: true\n  interface: {name: ha0}\n", true},
		{"pair, nic", "ha:\n  enabled: true\n  interface: {match: {mac: \"aa:bb:cc:dd:ee:03\"}, name: ha0}\n", false},
		{"pair, vlan", "ha:\n  enabled: true\n  interface: {link: v99, address: 192.168.255.1/30}\n", false},
		{"standalone", "hostname: fw\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEnforced(t)
			why := f.s.deviceDone([]byte(tc.doc), nil)
			if (why != "") != tc.want {
				t.Fatalf("why=%q", why)
			}
			if tc.want && (f.s.flow.Done(StepDevice) || !strings.Contains(why, "HA link")) {
				t.Errorf("step 1 completed or the message is empty: %q", why)
			}
		})
	}
}
