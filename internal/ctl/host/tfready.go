// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-CLI-62: `dmzctl host check --tf-ready`. APIPort is the port selftest and the docs use for `dmzd serve --listen <addr>:8443`.
const APIPort = "8443"

// Paths of the API listener's files (cmd/dmzd serve defaults).
const (
	apiCertFile  = "/etc/dmz/api.crt"
	apiTokenFile = "/etc/dmz/api-tokens.json"
)

// dial is the TCP connect of the listener row (a test seam). It connects from the box to itself: no probing of the network.
var dial = func(addr string, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// TFRows are the lines of the Terraform-ready list; Level is OK or FIX and Detail names the fixing command. from is the --from value ("" = none).
func TFRows(c *cli.Ctx, path, from string) []Row {
	var rows []Row
	add := func(ok bool, what, good, fix string) {
		if ok {
			rows = append(rows, Row{"OK", what, good})
		} else {
			rows = append(rows, Row{"FIX", what, fix})
		}
	}
	cfg, err := cli.LoadConfig(path)
	var m *model.Model
	if err == nil {
		m, err = model.Resolve(cfg)
	}
	if err != nil || len(m.Lans) == 0 {
		add(false, "gateway.yml", "", path+" is missing or invalid: dmzctl host adopt --write, then dmzctl validate")
		return append(rows, tfRuntimeRows(c, nil, "")...)
	}

	// the management address: the first LAN zone that has an address, and the api service allowed to it (the render follows the model)
	var lan *model.Lan
	for _, l := range m.Lans {
		if l.Addr != nil {
			lan = l
			break
		}
	}
	if lan == nil {
		add(false, "management address", "", "no LAN zone has an address: set lan.address in gateway.yml")
		return append(rows, tfRuntimeRows(c, nil, "")...)
	}
	addr := lan.Addr.Addr.String()
	svc := m.Firewall.LanToLocal
	if lan.ToLocal != nil {
		svc = lan.ToLocal
	}
	hasAPI := false
	for _, s := range svc {
		hasAPI = hasAPI || s == "api"
	}
	reach, fixReach := true, ""
	if from != "" {
		reach, fixReach = fromAdmitted(m, lan, from, hasAPI)
	}
	add(reach, "management address", addr+" (zone "+lan.Zone+")"+fromNote(from), fixReach)
	add(hasAPI, "api rule", "the api service is in lan_to_local for zone "+lan.Zone+": the input rule for port "+APIPort+" is rendered",
		"add api to firewall.lan_to_local (or lan.to_local of zone "+lan.Zone+"), then dmzctl apply")
	return append(rows, tfRuntimeRows(c, m, net.JoinHostPort(addr, APIPort))...)
}

func fromNote(from string) string {
	if from == "" {
		return ""
	}
	return ", reachable from " + from
}

// fromAdmitted says whether the LAN rules admit the workstation: it lies in a network the zone serves, and api is allowed there.
func fromAdmitted(m *model.Model, lan *model.Lan, from string, hasAPI bool) (bool, string) {
	var p netip.Prefix
	if pf, err := netip.ParsePrefix(from); err == nil {
		p = pf.Masked()
	} else if ad, err := netip.ParseAddr(from); err == nil {
		p = netip.PrefixFrom(ad, ad.BitLen())
	} else {
		return false, "--from " + from + " is neither an address nor a CIDR"
	}
	for _, n := range m.ClientNets(lan) {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			if !hasAPI {
				return false, "zone " + lan.Zone + " admits " + from + " but not the api service: add api to lan_to_local"
			}
			return true, ""
		}
	}
	return false, from + " is in no network of zone " + lan.Zone + ": add it to lan.remote_networks or routes (zone " + lan.Zone + "), or run Terraform from inside the LAN"
}

// tfRuntimeRows are the rows that look at the running box. addr is the listener address (empty when the config gave none).
func tfRuntimeRows(c *cli.Ctx, m *model.Model, addr string) []Row {
	var rows []Row
	add := func(ok bool, what, good, fix string) {
		if ok {
			rows = append(rows, Row{"OK", what, good})
		} else {
			rows = append(rows, Row{"FIX", what, fix})
		}
	}
	if addr == "" {
		add(false, "listener", "", "fix the config first, then: dmzd serve --listen <lan address>:"+APIPort)
	} else {
		err := dial(addr, 2*time.Second)
		add(err == nil, "listener", addr+" accepts a connection", "nothing answers on "+addr+": start dmzd with --listen "+addr+" (systemctl edit dmzd, ExecStart=/usr/bin/dmzd serve --listen "+addr+"), then systemctl restart dmzd")
	}
	fp, ferr := certFingerprint(c.RP(apiCertFile))
	add(ferr == nil, "certificate fingerprint", "SHA-256 "+fp, "no readable API certificate ("+apiCertFile+"): dmzd serve --listen makes one at its first start")
	tok, terr := hasApplyToken(c.RP(apiTokenFile))
	add(terr == nil && tok, "apply token", "a token of scope apply (or admin) exists", "dmzd token create terraform --scope apply (the secret is shown once: put it in terraform.tfvars)")
	add(unit(c, "is-active", "dmzd.service") == "active", "dmzd", "running", "systemctl enable --now dmzd")
	managed, pending := Managed(c)
	add(managed && !pending, "takeover confirmed", "dmzd manages the interfaces", map[bool]string{true: "dmzctl host confirm", false: "dmzctl host takeover, then dmzctl host confirm"}[pending])
	if m != nil && m.Ha != nil {
		up := linkUp(c, m.Ha.Link.Name)
		add(up, "HA link", m.Ha.Link.Name+" is up", "bring up the HA link "+m.Ha.Link.Name+" (cable, ip link set "+m.Ha.Link.Name+" up) and check the peer: dmzctl ha status")
	}
	return rows
}

func linkUp(c *cli.Ctx, name string) bool {
	if name == "" {
		return false
	}
	r := c.ExecRaw(5*time.Second, applyCmd("ip", "-j", "link", "show", "dev", name))
	if r.Err != nil {
		return false
	}
	var l []struct {
		Operstate string   `json:"operstate"`
		Flags     []string `json:"flags"`
	}
	if json.Unmarshal([]byte(r.Stdout), &l) != nil || len(l) == 0 {
		return false
	}
	if l[0].Operstate == "UP" {
		return true
	}
	for _, f := range l[0].Flags { // a point-to-point link may report UNKNOWN with LOWER_UP
		if f == "LOWER_UP" && l[0].Operstate == "UNKNOWN" {
			return true
		}
	}
	return false
}

func certFingerprint(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("%s holds no PEM certificate", path)
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(blk.Bytes)
	var h []string
	for _, x := range sum {
		h = append(h, fmt.Sprintf("%02X", x))
	}
	return strings.Join(h, ":"), nil
}

// hasApplyToken reads scopes only (R-API-2: the file holds hashes, never a token). Admin includes apply.
func hasApplyToken(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var l []api.Token
	if err := json.Unmarshal(b, &l); err != nil {
		return false, err
	}
	for _, t := range l {
		if t.Scope == "apply" || t.Scope == "admin" {
			return true, nil
		}
	}
	return false, nil
}

func runTFReady(c *cli.Ctx, a *cli.Args) int {
	rows := TFRows(c, c.ConfigPath(a), a.Str("from"))
	t := [][]string{{"", "ITEM", "STATE"}}
	bad := 0
	for _, r := range rows {
		if r.Level != "OK" {
			bad++
		}
		t = append(t, []string{r.Level, r.What, r.Detail})
	}
	c.Printf("%s", cli.Table(t))
	if bad > 0 {
		c.Printf("\n%d item(s) to fix before Terraform can manage this box.\n", bad)
		return 1
	}
	c.Println("\nThe box is Terraform-ready.")
	return 0
}
