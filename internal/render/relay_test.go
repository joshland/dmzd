// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// Q-DHCP-2: no reference example has lan.dhcp.relay_subnets (the reference/ tree is the owner's), so the output lives in testdata/relay-subnets.
// UPDATE_GOLDEN=1 go test ./internal/render -run Relay rewrites the golden files from the renderer.

func relayCase(t *testing.T) (*model.Model, *plan.Plan) {
	t.Helper()
	return renderShapingCase(t, "relay-subnets") // loads testdata/<name>/gateway.yml, resolves, renders
}

const (
	relayKea    = "/etc/kea/kea-dhcp4.conf"
	relayLeased = "/etc/dmz/leased.json"
)

// relayGoldenFiles are the files whose bytes the fixture pins: Kea, the lease-zone table, the ruleset, dnsdist's data and chrony's allow list, and the zone
// networkd files that carry the routes back.
func relayGoldenFiles(p *plan.Plan) []string {
	var out []string
	for _, f := range p.Files {
		switch {
		case f.Path == relayKea, f.Path == relayLeased, f.Path == "/etc/dmz/nftables.nft", f.Path == "/etc/chrony.conf",
			strings.HasPrefix(f.Path, "/etc/systemd/network/") && strings.HasSuffix(f.Path, ".network") && strings.Contains(f.Content, "Destination="),
			strings.HasPrefix(f.Path, "/etc/dmz/dns-overrides"):
			out = append(out, f.Path)
		}
	}
	return out
}

// R-DHCP-10, R-DHCP-11, R-DHCP-12. TestRelay_RDHCP10_Golden: the fixture's files are the golden bytes.
func TestRelay_RDHCP10_Golden(t *testing.T) {
	_, p := relayCase(t)
	files := relayGoldenFiles(p)
	if len(files) < 6 {
		t.Fatalf("expected the Kea, leased.json, nftables, dnsdist, chrony and two network files, got %v", files)
	}
	for _, f := range files {
		got, _ := fileText(p, f)
		gp := filepath.Join("testdata", "relay-subnets", plan.FileName(f))
		if os.Getenv("UPDATE_GOLDEN") != "" {
			if err := os.WriteFile(gp, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(gp)
		if err != nil {
			t.Fatal(err)
		}
		if string(want) != got {
			t.Errorf("%s: %s", f, firstDiffText(string(want), got))
		}
	}
}

type keaSub struct {
	ID       uint32 `json:"id"`
	Subnet   string `json:"subnet"`
	Pools    []struct{ Pool string }
	Options  []struct{ Name, Data string } `json:"option-data"`
	Valid    int                           `json:"valid-lifetime"`
	Reserved []any                         `json:"reservations"`
}

func keaSubnets(t *testing.T, p *plan.Plan) map[string]keaSub {
	t.Helper()
	text, ok := fileText(p, relayKea)
	if !ok {
		t.Fatal("no Kea file")
	}
	var doc struct{ Dhcp4 struct{ Subnet4 []keaSub } }
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]keaSub{}
	ids := map[uint32]string{}
	for _, s := range doc.Dhcp4.Subnet4 {
		if prev, dup := ids[s.ID]; dup {
			t.Errorf("subnet id %d is used by %s and %s", s.ID, prev, s.Subnet)
		}
		ids[s.ID] = s.Subnet
		out[s.Subnet] = s
	}
	return out
}

func (s keaSub) option(name string) string {
	for _, o := range s.Options {
		if o.Name == name {
			return o.Data
		}
	}
	return "<none>"
}

// R-DHCP-10. TestRelay_RDHCP10_KeaSubnets: every relay subnet is a Kea subnet4 with a pool, an id derived from the network address (so it neither collides with
// a zone's position id nor moves when another subnet is added), the zone's lease time and no reservations; the zones' own subnets are unchanged.
func TestRelay_RDHCP10_KeaSubnets(t *testing.T) {
	_, p := relayCase(t)
	subs := keaSubnets(t, p)
	if len(subs) != 6 {
		t.Fatalf("want 2 zone subnets and 4 relay subnets, got %d: %v", len(subs), subs)
	}
	for _, tc := range []struct {
		subnet, pool string
		id           uint32
		valid        int
	}{
		{"10.20.0.0/24", "10.20.0.100 - 10.20.0.199", 1, 0},
		{"10.30.0.0/24", "10.30.0.100 - 10.30.0.199", 2, 1800},
		{"10.200.1.0/24", "10.200.1.10 - 10.200.1.250", 10<<24 | 200<<16 | 1<<8, 0},
		{"10.200.2.0/24", "10.200.2.100 - 10.200.2.200", 10<<24 | 200<<16 | 2<<8, 0},
		{"10.201.0.0/22", "10.201.0.10 - 10.201.3.200", 10<<24 | 201<<16, 0},
		{"10.210.5.0/24", "10.210.5.20 - 10.210.5.200", 10<<24 | 210<<16 | 5<<8, 1800},
	} {
		s, ok := subs[tc.subnet]
		if !ok {
			t.Errorf("%s: no subnet4", tc.subnet)
			continue
		}
		if s.ID != tc.id || len(s.Pools) != 1 || s.Pools[0].Pool != tc.pool || s.Valid != tc.valid || len(s.Reserved) != 0 {
			t.Errorf("%s: id %d pools %v valid %d reservations %d, want id %d pool %q valid %d", tc.subnet, s.ID, s.Pools, s.Valid, len(s.Reserved), tc.id, tc.pool, tc.valid)
		}
	}
}

// R-DHCP-12. TestRelay_RDHCP12_Options: the router is the subnet's gateway (default its first address), the zone's resolver, domain and time service are
// handed out unless the entry's options replace them; a zone without DNS hands out the WAN resolvers as it does for its own subnet.
func TestRelay_RDHCP12_Options(t *testing.T) {
	_, p := relayCase(t)
	subs := keaSubnets(t, p)
	for _, tc := range []struct {
		subnet, routers, dns, domain, ntp string
	}{
		{"10.200.1.0/24", "10.200.1.1", "10.20.0.1", "office.example.net", "10.20.0.1"},
		{"10.200.2.0/24", "10.200.2.254", "10.20.0.1", "office.example.net", "10.20.0.1"},
		{"10.201.0.0/22", "10.201.0.1", "10.20.0.1, 10.20.0.53", "branch.example.net", "10.20.0.123"},
		{"10.210.5.0/24", "10.210.5.1", "9.9.9.9, 149.112.112.112", "<none>", "10.30.0.1"},
	} {
		s := subs[tc.subnet]
		got := [4]string{s.option("routers"), s.option("domain-name-servers"), s.option("domain-name"), s.option("ntp-servers")}
		if got != [4]string{tc.routers, tc.dns, tc.domain, tc.ntp} {
			t.Errorf("%s: options %v, want routers %s dns %s domain %s ntp %s", tc.subnet, got, tc.routers, tc.dns, tc.domain, tc.ntp)
		}
	}
}

// R-DHCP-11. TestRelay_RDHCP11_RouteBack: each relay subnet is a route of its zone through the relay's address, in the zone's networkd file and as a legal source
// on the zone's interface (Q-RT-1); the other zone has none of them.
func TestRelay_RDHCP11_RouteBack(t *testing.T) {
	m, p := relayCase(t)
	want := map[string]string{"10.200.1.0/24": "10.20.0.9", "10.200.2.0/24": "10.20.0.9", "10.201.0.0/22": "10.20.0.10", "10.210.5.0/24": "10.30.0.7"}
	if len(m.Routes) != len(want) {
		t.Fatalf("model routes: %v", m.Routes)
	}
	zone := map[string]string{"10.200.1.0/24": "office", "10.200.2.0/24": "office", "10.201.0.0/22": "office", "10.210.5.0/24": "guest"}
	for _, r := range m.Routes {
		if want[r.To.String()] != r.Via.String() || zone[r.To.String()] != r.Zone {
			t.Errorf("route %s via %s zone %s", r.To, r.Via, r.Zone)
		}
	}
	nft, _ := fileText(p, "/etc/dmz/nftables.nft")
	for _, l := range strings.Split(nft, "\n") {
		if !strings.Contains(l, "spoofed IPv4 source on") {
			continue
		}
		for sub := range want {
			in := strings.Contains(l, sub)
			if in != strings.Contains(l, `iifname "v`+map[string]string{"office": "20", "guest": "30"}[zone[sub]]+`"`) {
				t.Errorf("anti-spoof line %q: %s present=%v, but its zone is %s", l, sub, in, zone[sub])
			}
		}
	}
	netNet := 0
	for _, f := range p.Files {
		if strings.HasSuffix(f.Path, ".network") && strings.Contains(f.Content, "Destination=10.200.1.0/24\nGateway=10.20.0.9\n") &&
			strings.Contains(f.Content, "Destination=10.201.0.0/22\nGateway=10.20.0.10\n") && !strings.Contains(f.Content, "10.210.5.0") {
			netNet++
		}
	}
	if netNet != 1 {
		t.Errorf("want one .network with the office routes and not the guest one, got %d", netNet)
	}
}

// R-DHCP-12, R-DNSN-2. TestRelay_RDHCP12_LeaseNamesAndResolver: a lease of a relay subnet gets a name under its zone's domain (leased.json lists the subnet in the zone), and
// the zone's resolver and chrony answer the subnet.
func TestRelay_RDHCP12_LeaseNamesAndResolver(t *testing.T) {
	_, p := relayCase(t)
	text, _ := fileText(p, relayLeased)
	var table struct {
		Zones []struct {
			Zone     string
			Networks []string
		}
	}
	if err := json.Unmarshal([]byte(text), &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Zones) != 1 || table.Zones[0].Zone != "office" || strings.Join(table.Zones[0].Networks, " ") != "10.20.0.0/24 10.200.1.0/24 10.200.2.0/24 10.201.0.0/22" {
		t.Errorf("leased.json zones: %s", text)
	}
	for _, f := range p.Files {
		if strings.HasPrefix(f.Path, "/etc/dmz/dns-overrides") && !strings.Contains(f.Content, "10.200.1.0/24") {
			t.Errorf("%s: dnsdist's zone nets lack the relay subnet", f.Path)
		}
	}
	if chrony, ok := fileText(p, "/etc/chrony.conf"); !ok || !strings.Contains(chrony, "allow 10.201.0.0/22") {
		t.Errorf("chrony.conf does not allow the relay subnet:\n%s", chrony)
	}
}

// Q-DHCP-2, R-DHCP-10. TestRelay_RDHCP10_NoRelayNoChange: a document without relay_subnets renders no relay subnet, no id above the zones' and no route.
func TestRelay_RDHCP10_NoRelayNoChange(t *testing.T) {
	doc, err := config.Load(filepath.Join("testdata", "shaping-standalone", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Routes) != 0 {
		t.Errorf("routes: %v", m.Routes)
	}
	for sub, s := range keaSubnets(t, Render(m)) {
		if s.ID >= 1<<24 {
			t.Errorf("%s has id %d", sub, s.ID)
		}
	}
}

// R-DHCP-13. TestRelay_RDHCP13_ReservationsGoToTheirSubnet: each reservation of a zone is rendered in the Kea subnet that holds its address, the zone's own or
// one of its relay subnets, in document order; the other subnets stay without reservations.
func TestRelay_RDHCP13_ReservationsGoToTheirSubnet(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "relay-subnets", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const anchor = "      range: 10.20.0.100 - 10.20.0.199\n"
	text := strings.Replace(string(b), anchor, anchor+`      reservations:
        - {hostname: ap-far, mac: "aa:bb:cc:00:00:11", ip: 10.200.1.5}
        - {hostname: printer, mac: "aa:bb:cc:00:00:12", ip: 10.20.0.20}
        - {mac: "aa:bb:cc:00:00:13", ip: 10.200.1.251}
        - {hostname: cam, mac: "aa:bb:cc:00:00:14", ip: 10.201.3.250}
`, 1)
	if text == string(b) {
		t.Fatal("fixture changed")
	}
	subs := keaSubnets(t, renderText(t, text))
	for subnet, want := range map[string][]string{
		"10.20.0.0/24":  {"10.20.0.20"},
		"10.200.1.0/24": {"10.200.1.5", "10.200.1.251"},
		"10.200.2.0/24": nil,
		"10.201.0.0/22": {"10.201.3.250"},
		"10.30.0.0/24":  nil,
		"10.210.5.0/24": nil,
	} {
		var got []string
		for _, r := range subs[subnet].Reserved {
			got = append(got, r.(map[string]any)["ip-address"].(string))
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: reservations %v, want %v", subnet, got, want)
		}
	}
}

// Q-DHCP-7: a relay subnet inside a `routes:` entry of the same zone renders both routes (the more specific one wins in the kernel) and a ruleset
// that nft accepts: the anti-spoof set holds the nested prefixes.
func TestRelay_QDHCP7_RelaySubnetInsideARoute(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "relay-subnets", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	y := strings.Replace(string(b), "\nfirewall:", "\nroutes:\n  - {to: 10.200.0.0/16, via: 10.20.0.5}\nfirewall:", 1)
	f := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(f, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("does not validate: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := Render(m)
	var nets string
	for _, f := range p.Files {
		if strings.HasPrefix(f.Path, "/etc/systemd/network/") && strings.HasSuffix(f.Path, ".network") {
			nets += f.Content
		}
	}
	for _, want := range []string{"Destination=10.200.0.0/16\nGateway=10.20.0.5", "Destination=10.200.1.0/24\nGateway=10.20.0.9"} {
		if !strings.Contains(nets, want) {
			t.Errorf("no route %q:\n%s", want, nets)
		}
	}
	nftCheck(t, []byte(p.File("/etc/dmz/nftables.nft").Content))
}

// R-DHCP-16, Q-DHCP-8: the zone's options replace its option 6 and add options 66 and 67 with next-server and the file field; a relay subnet's own
// options win over the zone's; a reservation's options are its own option-data and header fields. kea-dhcp4 -t accepts the result.
func TestKea_RDHCP16_Overrides(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "relay-subnets", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	y := strings.Replace(string(b), "      range: 10.20.0.100 - 10.20.0.199\n", `      range: 10.20.0.100 - 10.20.0.199
      options: {dns_servers: [10.20.0.53, 192.0.2.53], tftp_server: 10.20.0.5, boot_file: pxelinux.0}
      reservations:
        - {hostname: lab, mac: "aa:bb:cc:00:00:09", ip: 10.20.0.30, options: {dns_servers: [192.0.2.1], domain: lab.example.net, tftp_server: boot.example.net, boot_file: 'http://10.20.0.5/lab.ipxe'}}
        - {hostname: plain, mac: "aa:bb:cc:00:00:0a", ip: 10.20.0.31}
`, 1)
	y = strings.Replace(y, "            domain: branch.example.net\n", "            domain: branch.example.net\n            tftp_server: 10.201.0.5\n            boot_file: ipxe.efi\n", 1)
	f := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(f, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("does not validate: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	kea := Render(m).File("/etc/kea/kea-dhcp4.conf").Content
	var conf struct {
		Dhcp4 struct {
			Subnets []struct {
				Subnet       string           `json:"subnet"`
				NextServer   string           `json:"next-server"`
				BootFile     string           `json:"boot-file-name"`
				Options      []map[string]any `json:"option-data"`
				Reservations []struct {
					IP         string           `json:"ip-address"`
					NextServer string           `json:"next-server"`
					BootFile   string           `json:"boot-file-name"`
					Options    []map[string]any `json:"option-data"`
				} `json:"reservations"`
			} `json:"subnet4"`
		} `json:"Dhcp4"`
	}
	if err := json.Unmarshal([]byte(kea), &conf); err != nil {
		t.Fatal(err)
	}
	opt := func(os []map[string]any, name string) string {
		for _, o := range os {
			if o["name"] == name {
				return o["data"].(string)
			}
		}
		return ""
	}
	seen := 0
	for _, s := range conf.Dhcp4.Subnets {
		switch s.Subnet {
		case "10.20.0.0/24":
			seen++
			if opt(s.Options, "domain-name-servers") != "10.20.0.53, 192.0.2.53" || opt(s.Options, "tftp-server-name") != "10.20.0.5" ||
				opt(s.Options, "boot-file-name") != "pxelinux.0" || s.NextServer != "10.20.0.5" || s.BootFile != "pxelinux.0" {
				t.Errorf("zone subnet: %+v", s)
			}
			for _, r := range s.Reservations {
				switch r.IP {
				case "10.20.0.30":
					if opt(r.Options, "domain-name-servers") != "192.0.2.1" || opt(r.Options, "domain-name") != "lab.example.net" ||
						opt(r.Options, "tftp-server-name") != "boot.example.net" || opt(r.Options, "boot-file-name") != "http://10.20.0.5/lab.ipxe" ||
						r.NextServer != "" || r.BootFile != "http://10.20.0.5/lab.ipxe" {
						t.Errorf("reservation with options: %+v", r)
					}
				case "10.20.0.31":
					if r.Options != nil || r.NextServer != "" || r.BootFile != "" {
						t.Errorf("a reservation without options has some: %+v", r)
					}
				}
			}
		case "10.201.0.0/22":
			seen++
			if opt(s.Options, "domain-name-servers") != "10.20.0.1, 10.20.0.53" || opt(s.Options, "tftp-server-name") != "10.201.0.5" ||
				opt(s.Options, "boot-file-name") != "ipxe.efi" || s.NextServer != "10.201.0.5" || s.BootFile != "ipxe.efi" {
				t.Errorf("relay subnet with its own options: %+v", s)
			}
		case "10.200.1.0/24":
			seen++
			if opt(s.Options, "tftp-server-name") != "10.20.0.5" || s.NextServer != "10.20.0.5" || opt(s.Options, "domain-name-servers") != "10.20.0.53, 192.0.2.53" {
				t.Errorf("relay subnet without options does not take the zone's: %+v", s)
			}
		}
	}
	if seen != 3 {
		t.Fatalf("saw %d of the 3 subnets:\n%s", seen, kea)
	}
	keaCheck(t, kea)
}

// keaCheck runs kea-dhcp4 -t on a configuration when kea-dhcp4 is installed.
func keaCheck(t *testing.T, conf string) {
	t.Helper()
	bin, err := exec.LookPath("kea-dhcp4")
	if err != nil {
		t.Skip("kea-dhcp4 is not installed")
	}
	// the configuration is checked, not this machine: its interfaces (v20, v30) do not exist here
	conf = regexp.MustCompile(`(?s)"interfaces": \[[^\]]*\]`).ReplaceAllString(conf, `"interfaces": []`)
	f := filepath.Join(t.TempDir(), "kea-dhcp4.conf")
	if err := os.WriteFile(f, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-t", f).CombinedOutput(); err != nil {
		t.Fatalf("kea-dhcp4 -t: %v\n%s", err, out)
	}
}
