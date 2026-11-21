// SPDX-License-Identifier: GPL-2.0-only

package setup

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

// R-CLI-65: the shared-WAN pair in dmz-setup.

var (
	// sharedHead is the answers up to the pair question with a DHCP WAN; sharedTail the firewall section.
	sharedHead = []string{
		"fw-a",
		"aa:bb:cc:dd:ee:01", "", "gateway", "dhcp", "",
		"aa:bb:cc:dd:ee:02", "", "flat", "10.10.0.1/24", "lan.example.net",
		"y", "", "", "n", "y", "-",
	}
	sharedTail = []string{"y", "", "", "n"}
)

// sharedScript: the pair question, the shape, the role, the HA link (mac, name, address), the peer, then mid.
func sharedScript(role string, mid ...string) []string {
	a := append([]string(nil), sharedHead...)
	a = append(a, "y", "shared", role, "aa:bb:cc:dd:ee:03", "", "", "")
	a = append(a, mid...)
	return append(a, sharedTail...)
}

// flat lists a mapping as sorted path=value lines, so two documents compare without their key order.
func flat(v any, path string, out *[]string) {
	if m, ok := v.(*config.Map); ok {
		for _, k := range m.Keys() {
			x, _ := m.Get(k.(string))
			flat(x, path+"."+k.(string), out)
		}
		return
	}
	*out = append(*out, fmt.Sprintf("%s=%v", path, v))
}

func flatOf(m *config.Map) string {
	var out []string
	flat(m, "ha", &out)
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestShared_RCLI65_PrimaryAndSecondaryValidateAndResolve(t *testing.T) {
	for _, tc := range []struct {
		name, role string
		mid        []string
		peerLAN    string
		witness    any
		delay      int64
		secret     bool
	}{
		{"primary defaults", "primary", []string{"", "", "", "", "", "y", ""}, "10.10.0.2", nil, 300, true},
		{"primary witness delay", "primary", []string{"10.10.0.3", "10.10.0.9", "120", "", "", "y", ""}, "10.10.0.3", "10.10.0.9", 120, true},
		{"secondary", "secondary", []string{"", "-", "", "", "", "n", "s3cret", ""}, "10.10.0.2", nil, 300, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(sharedScript(tc.role, tc.mid...), nil)
			cfg, secret := r.gather(t, nil)
			if errs := validate.Validate(cfg); len(errs) != 0 {
				t.Fatalf("validate: %v\n%s", errs, r.out)
			}
			if _, err := model.Resolve(cfg); err != nil {
				t.Fatalf("resolve: %v", err)
			}
			ha := sub(cfg, "ha")
			if get(t, ha, "wan", "shared") != true || get(t, ha, "peer_lan") != tc.peerLAN || get(t, ha, "takeback", "delay") != tc.delay {
				t.Errorf("ha:\n%s", flatOf(ha))
			}
			if _, ok := sub(ha, "vip").Get("wan"); ok {
				t.Error("vip.wan written on a shared pair")
			}
			if w, ok := ha.Get("witness"); tc.witness == nil && ok || tc.witness != nil && w != tc.witness {
				t.Errorf("witness = %v", w)
			}
			if get(t, sub(cfg, "wan"), "address") != "dhcp" {
				t.Error("WAN is not dhcp")
			}
			if (secret != "") != tc.secret {
				t.Errorf("secret %q", secret)
			}
		})
	}
}

// The ha: block is the one the page drafts for the same inputs (R-WEB-6), apart from preempt: setup asks it, the page does not write it.
func TestShared_RCLI65_HABlockEqualsTheWebbsDraft(t *testing.T) {
	r := newRig(sharedScript("primary", "10.10.0.3", "10.10.0.5", "", "", "", "y", ""), nil)
	cfg, _ := r.gather(t, nil)
	f := webbs.Form{Topology: webbs.SharedHA, Role: "primary", HAMAC: "aa:bb:cc:dd:ee:03", HAName: "ha0", HAAddr: "192.168.255.1/30", HAPeer: "192.168.255.2",
		VIPLAN: "10.10.0.254/24", PeerLAN: "10.10.0.3", Witness: "10.10.0.5", VRID: 10, WANAddress: "dhcp"}
	b, err := f.YAML()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	got := flatOf(sub(cfg, "ha"))
	got = strings.Replace(got, "ha.preempt=true\n", "", 1)
	got = strings.Replace(got, "\nha.preempt=true", "", 1)
	if want := flatOf(sub(doc.(*config.Map), "ha")); got != want {
		t.Errorf("setup ha:\n%s\nwebbs ha:\n%s", got, want)
	}
}

func TestShared_RCLI65_OutsideTheLANIsReAsked(t *testing.T) {
	r := newRig(sharedScript("primary", "192.0.2.9", "10.10.0.3", "10.10.1.5", "", "10", "", "", "", "y", ""), nil)
	cfg, _ := r.gather(t, nil)
	out := r.out.String()
	for _, w := range []string{"peer_lan must be inside the LAN network 10.10.0.0/24", "the witness must be inside the LAN network", "integer, at least 30"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	if get(t, sub(cfg, "ha"), "peer_lan") != "10.10.0.3" {
		t.Errorf("ha:\n%s", flatOf(sub(cfg, "ha")))
	}
}

func TestShared_RCLI65_StaticWANIsNotOfferedTheSharedShape(t *testing.T) {
	r := newRig(haPrimary, nil) // the vip path, bytes as before
	cfg, _ := r.gather(t, nil)
	if strings.Contains(r.out.String(), "pair shape") || !strings.Contains(r.out.String(), "needs the WAN on DHCP") {
		t.Errorf("output:\n%s", r.out)
	}
	if _, ok := sub(cfg, "ha").Get("peer_lan"); ok {
		t.Error("peer_lan on a vip pair")
	}
}

func TestShared_RCLI65_VIPShapeStaysAvailableOnDHCP(t *testing.T) {
	a := append([]string(nil), sharedHead...)
	a = append(a, "y", "vip", "primary", "aa:bb:cc:dd:ee:03", "", "", "", "203.0.113.3/29", "", "", "y", "")
	r := newRig(append(a, sharedTail...), nil)
	cfg, _ := r.gather(t, nil)
	ha := sub(cfg, "ha")
	if get(t, ha, "vip", "wan") != "203.0.113.3/29" {
		t.Errorf("ha:\n%s", flatOf(ha))
	}
	if _, ok := ha.Get("wan"); ok {
		t.Error("ha.wan on a vip pair")
	}
}

const sharedPrev = `schema_version: 2
hostname: fw-a
wan: {match: {mac: "aa:bb:cc:dd:ee:01"}, name: wan0, mode: gateway, address: dhcp, dns: [9.9.9.9]}
lan: {match: {mac: "aa:bb:cc:dd:ee:02"}, name: lan0, mode: flat, address: 10.10.0.1/24, domain: lan.example.net}
ha:
  enabled: true
  role: primary
  interface: {match: {mac: "aa:bb:cc:dd:ee:03"}, name: ha0, address: 192.168.255.1/30}
  peer: 192.168.255.2
  vip: {lan: 10.10.0.254/24}
  vrid: 10
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  sync_key_file: /etc/dmz/ha/sync.key
  wan: {shared: true, mac: "02:dd:7a:00:0a:99"}
  peer_lan: 10.10.0.7
  witness: 10.10.0.5
  takeback: {mode: delay, delay: 90, max: 5}
  keep_me: 1
`

// allDefaults answers every prompt with the default.
type allDefaults struct{}

func (*allDefaults) Read(p []byte) (int, error) { return copy(p, "\n"), nil }

func TestShared_RCLI37_RCLI65_RerunKeepsValues(t *testing.T) {
	prev, err := config.Parse([]byte(sharedPrev))
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(nil, nil)
	r.env.In = &allDefaults{}
	cfg, _ := r.gather(t, prev.(*config.Map))
	ha := sub(cfg, "ha")
	for k, want := range map[string]any{"peer_lan": "10.10.0.7", "witness": "10.10.0.5", "keep_me": int64(1)} {
		if get(t, ha, k) != want {
			t.Errorf("%s = %v, want %v", k, get(t, ha, k), want)
		}
	}
	if get(t, ha, "takeback", "delay") != int64(90) || get(t, ha, "takeback", "max") != int64(5) || get(t, ha, "wan", "mac") != "02:dd:7a:00:0a:99" {
		t.Errorf("ha:\n%s", flatOf(ha))
	}
}

func TestShared_RCLI65_StaticWANOnASharedFileSwitchesToDHCP(t *testing.T) {
	static := strings.Replace(sharedPrev, "address: dhcp, dns", "address: 203.0.113.2/29, gateway: 203.0.113.1, dns", 1)
	prev, err := config.Parse([]byte(static))
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(nil, nil)
	r.env.In = &allDefaults{}
	cfg, _ := r.gather(t, prev.(*config.Map))
	if !strings.Contains(r.out.String(), "switch the WAN to DHCP") {
		t.Errorf("not asked:\n%s", r.out)
	}
	w := sub(cfg, "wan")
	if _, ok := w.Get("gateway"); get(t, w, "address") != "dhcp" || ok || get(t, sub(cfg, "ha"), "wan", "shared") != true {
		t.Errorf("wan address %v, ha:\n%s", get(t, w, "address"), flatOf(sub(cfg, "ha")))
	}
}

func TestShared_RCLI65_NoHAKeepsTheSharedKeys(t *testing.T) {
	prev, err := config.Parse([]byte(sharedPrev))
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(nil, nil)
	r.env.In = &haDecliner{out: r.out}
	cfg, _ := r.gather(t, prev.(*config.Map))
	ha := sub(cfg, "ha")
	if get(t, ha, "enabled") != false || get(t, ha, "peer_lan") != "10.10.0.7" || get(t, ha, "wan", "shared") != true {
		t.Errorf("ha:\n%s", flatOf(ha))
	}
}
