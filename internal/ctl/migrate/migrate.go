// SPDX-License-Identifier: GPL-2.0-only

// Package migrate is `dmzctl migrate opnsense`: read an OPNsense config.xml backup and write a gateway.yml and a report (Q-MIG-2, R-MIG-1).
package migrate

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/migrate/check"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/parallel"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(cli.AliasOf(Spec(), "dmzctl config migrate")) } // R-CLI-105

// Spec is the `migrate` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "migrate", Root: cli.RootYes, Help: "convert another firewall's configuration",
		Desc: "dmzctl migrate opnsense --in config.xml [--out DIR] [--mac DEV=MAC]... [--node a|b] [--import-secrets [--force]]\n" +
			"dmzctl migrate check --sense config.xml [--verbose] [--no-live]\n" +
			"dmzctl migrate upgrade FILE [--out FILE]\n" +
			"dmzctl migrate scrub FILE [--out FILE] [--keep-map FILE] [--strict] [--keep-descriptions]\n\n" +
			"Reads an OPNsense or pfSense backup (System > Configuration > Backups, Diagnostics > Backup & Restore on pfSense) and writes gateway.yml and migration-report.md into DIR (default: the current directory).\n" +
			"It never touches this host and never copies a secret, unless --import-secrets is given (R-MIG-2, Q-WEB-4): then the HE tunnel update password goes straight into /etc/dmz/he/update.secret (0600, directory 0700, never replaced without --force) and is in no output.\n" +
			" A MAC address is not in the backup: give each NIC with --mac ix0=aa:bb:cc:dd:ee:ff (and ha0=... for an HA pair);\n" +
			"a missing one is written as a placeholder that fails validation, so the file cannot be applied by accident. Exit 0 when the file validates, 1 when it needs your edits.\n" +
			"Beside gateway.yml it writes gateway-parallel.yml: the same node beside the box in service, on its own proposed addresses, DHCP off, no CARP address,\n" +
			"the HE tunnel off (R-MIG-15, R-MIG-16); install the one you choose. The address list says which addresses duplicate the *Sense box's (R-MIG-19).\n" +
			"check compares the export, gateway.yml (-c) and the running node and lists every difference, grouped by what needs action (R-MIG-17).\n" +
			"upgrade brings the box's configuration to the current schema in steps, --check lists them (R-MIG-28); with FILE it rewrites a schema v1 file's\n" +
			"schema_version to 2 and nothing else (R-MIG-21).\n" +
			"scrub writes a copy of an export without secrets, certificates or identifying details, to share it (R-MIG-22).",
		Subs: []*cli.Spec{{Name: "opnsense", RootFn: opnsenseRoot, Help: "OPNsense or pfSense config.xml to gateway.yml and a report",
			Flags: []*cli.Flag{
				{Names: []string{"--in"}, Dest: "in", Kind: cli.String, Required: true, Metavar: "FILE", Help: "the config.xml backup"},
				{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Default: ".", Metavar: "DIR", Help: "where gateway.yml and migration-report.md go"},
				{Names: []string{"--nic"}, Dest: "nic", Kind: cli.Append, Metavar: "NIC=ROLE", Help: "this host's NIC and the role it takes: wan, lan, ha or a zone's name, e.g. --nic ens18=wan --nic ens19=lan --nic ens20=ha (no MAC typed; the takeover binds the name)"},
				{Names: []string{"--name"}, Dest: "name", Kind: cli.Append, Metavar: "DEV=NAME", Help: "the name of an OPNsense device on the new host, e.g. vtnet1=lan0 (default: named by its role, R-MIG-13)"},
				{Names: []string{"--ha-lan-vip"}, Dest: "ha-lan-vip", Kind: cli.String, Metavar: "CIDR", Help: "an HA pair: the LAN address both nodes share (R-MIG-14); any --ha-* flag writes the ha section"},
				{Names: []string{"--ha-wan-vip"}, Dest: "ha-wan-vip", Kind: cli.String, Metavar: "CIDR", Help: "an HA pair: the WAN address both nodes share"},
				{Names: []string{"--ha-zone-vip"}, Dest: "ha-zone-vip", Kind: cli.Append, Metavar: "ZONE=CIDR", Help: "an HA pair: the shared address of a LAN zone after the first (repeatable)"},
				{Names: []string{"--ha-role"}, Dest: "ha-role", Kind: cli.String, Metavar: "ROLE", Help: "primary or secondary (default: from --node)"},
				{Names: []string{"--ha-vlan"}, Dest: "ha-vlan", Kind: cli.Int, Metavar: "ID", Help: "the HA link is this VLAN (1-4094) on the LAN NIC, not a dedicated NIC (the heartbeat shares the NIC; the switch must carry the VLAN)"},
				{Names: []string{"--mgmt-vlan"}, Dest: "mgmt-vlan", Kind: cli.String, Metavar: "ID=CIDR", Help: "the box is reached on this VLAN of the LAN NIC with this address before the takeover (e.g. 450=172.16.77.199/24): the file keeps it as mgmt0, so the takeover keeps your session (R-MIG-27)"},
				{Names: []string{"--ha-mac"}, Dest: "ha-mac", Kind: cli.String, Metavar: "MAC", Help: "the dedicated HA NIC's MAC"},
				{Names: []string{"--mac"}, Dest: "mac", Kind: cli.Append, Metavar: "DEV=MAC", Help: "the MAC of an OPNsense device on the new host, e.g. ix0=aa:bb:cc:dd:ee:ff (--nic does the same by NIC name)"},
				{Names: []string{"--import-secrets"}, Dest: "import-secrets", Kind: cli.Bool, Help: "also write the secrets the export carries (the HE tunnel update password) straight into their 0600 files under /etc/dmz (R-SEC-41); they are in no output"},
				{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "with --import-secrets: replace a secret file that exists (default: leave it and say so)"},
				{Names: []string{"--node"}, Dest: "node", Kind: cli.String, Choices: []string{"a", "b"}, Help: "HA pair: this export is node a (primary) or b (secondary); default from the CARP advskew"},
			},
			Run: runOPNsense}, checkSpec(), upgradeSpec(), splitSpec(), scrubSpec()},
	}
}

var nicRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)

var macRE = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)

func runOPNsense(c *cli.Ctx, a *cli.Args) int {
	in := a.Str("in")
	data, err := os.ReadFile(in)
	if err != nil {
		return c.Fail(cli.Errorf("cannot read %s: %v", in, err))
	}
	macs := map[string]string{}
	for _, kv := range a.List("mac") {
		dev, mac, ok := strings.Cut(kv, "=")
		if !ok || dev == "" || !macRE.MatchString(mac) {
			return c.Fail(cli.Errorf("--mac wants DEV=aa:bb:cc:dd:ee:ff, got %q", kv))
		}
		macs[dev] = mac
	}
	names := map[string]string{}
	for _, kv := range a.List("name") {
		dev, n, ok := strings.Cut(kv, "=")
		if !ok || dev == "" || n == "" {
			return c.Fail(cli.Errorf("--name wants DEV=NAME (for example vtnet1=lan0), got %q", kv))
		}
		names[dev] = n
	}
	nics, noted := map[string]string{}, map[string]bool{}
	for _, kv := range a.List("nic") {
		nic, role, ok := strings.Cut(kv, "=")
		if !ok || !nicRE.MatchString(nic) || role == "" {
			return c.Fail(cli.Errorf("--nic wants NIC=ROLE, this host's NIC and its role (for example ens18=wan), got %q", kv))
		}
		if prev, dup := nics[strings.ToLower(role)]; dup && prev != nic {
			return c.Fail(cli.Errorf("--nic %s=%s and --nic %s=%s: one role, two NICs", prev, role, nic, role))
		}
		nics[strings.ToLower(role)] = nic
		if _, err := os.Stat("/sys/class/net"); err == nil && !noted[nic] {
			noted[nic] = true
			if _, err := os.Stat(filepath.Join("/sys/class/net", nic)); err != nil {
				fmt.Fprintf(c.Stderr, "note: this host has no NIC %s; the file names it anyway (for the box it is meant for)\n", nic)
			}
		}
	}
	var haOpt *opnsense.HAOptions
	if a.Str("ha-lan-vip") != "" || a.Str("ha-wan-vip") != "" || len(a.List("ha-zone-vip")) > 0 || a.Str("ha-role") != "" || a.Int("ha-vlan") != 0 || a.Str("ha-mac") != "" {
		haOpt = &opnsense.HAOptions{Role: a.Str("ha-role"), WANVIP: a.Str("ha-wan-vip"), LANVIP: a.Str("ha-lan-vip"), LinkVLAN: a.Int("ha-vlan"), LinkMAC: a.Str("ha-mac"), ZoneVIPs: map[string]string{}}
		for _, kv := range a.List("ha-zone-vip") {
			z, v, ok := strings.Cut(kv, "=")
			if !ok || z == "" || v == "" {
				return c.Fail(cli.Errorf("--ha-zone-vip wants ZONE=CIDR (for example kubernetes=10.40.0.254/24), got %q", kv))
			}
			haOpt.ZoneVIPs[z] = v
		}
		if haOpt.Role != "" && haOpt.Role != "primary" && haOpt.Role != "secondary" {
			return c.Fail(cli.Errorf("--ha-role is primary or secondary, got %q", haOpt.Role))
		}
	}
	var mgmt *opnsense.MgmtOptions
	if v := a.Str("mgmt-vlan"); v != "" {
		id, addr, ok := strings.Cut(v, "=")
		n, err := strconv.Atoi(id)
		p, perr := netip.ParsePrefix(addr)
		if !ok || err != nil || n < 1 || n > 4094 || perr != nil || !p.Addr().Is4() || p.Addr() == p.Masked().Addr() {
			return c.Fail(cli.Errorf("--mgmt-vlan wants VLAN=ADDRESS/PREFIX, a VLAN id 1 to 4094 and this box's IPv4 address on it (for example 450=172.16.77.199/24), got %q", v))
		}
		mgmt = &opnsense.MgmtOptions{VLAN: n, Addr: p.String()}
	}
	res, err := opnsense.Convert(data, opnsense.Options{MACs: macs, Names: names, NICs: nics, StrictDevices: true, HA: haOpt, Mgmt: mgmt, Node: a.Str("node"), Source: filepath.Base(in), ImportSecrets: a.Bool("import-secrets")})
	if err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	out := a.Str("out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	// gateway.yml holds no secret, but it names the network: 0640.
	if err := os.WriteFile(filepath.Join(out, "gateway.yml"), []byte(res.YAML), 0o640); err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	if err := os.WriteFile(filepath.Join(out, "migration-report.md"), []byte(res.Report.Markdown()), 0o640); err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	r := &res.Report
	off := ""
	if n := r.Count(opnsense.Off); n > 0 { // R-MIG-24
		off = fmt.Sprintf(", %d off or empty in the export", n)
	}
	fmt.Fprintf(c.Stdout, "wrote %s and %s: %d mapped, %d to review, %d not migrated%s\n",
		filepath.Join(out, "gateway.yml"), filepath.Join(out, "migration-report.md"), r.Count(opnsense.Mapped), r.Count(opnsense.Review), r.Count(opnsense.Unmapped), off)
	if err := writeParallel(c, out, res.YAML); err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	// R-RTG-9: what BGP the migrator did not take over is said here too, not only in the report file
	for _, it := range r.Items {
		if it.Level == opnsense.Unmapped && strings.HasPrefix(it.Area, "bgp") {
			fmt.Fprintf(c.Stdout, "warning: BGP, not migrated: %s\n", it.Text)
		}
	}
	secretFail := false
	for _, sec := range res.Secrets {
		// R-MIG-2 exception: the value goes to its file through the one door and is named nowhere (path and result only)
		err := secretfiles.Write(sec.Key, sec.Path, c.RP(sec.Path), sec.Value(), a.Bool("force"))
		switch {
		case err == nil:
			fmt.Fprintf(c.Stdout, "imported the secret for %s (mode 0600)\n", sec.Path)
		case errors.Is(err, secretfiles.ErrExists):
			fmt.Fprintf(c.Stdout, "%s exists: left alone (--force replaces it)\n", sec.Path)
			secretFail = true
		default:
			fmt.Fprintf(c.Stdout, "not imported: %v\n", err)
			secretFail = true
		}
	}
	if len(r.Errors) > 0 {
		fmt.Fprintf(c.Stdout, "gateway.yml does not validate yet (%d errors); first: %s\n", len(r.Errors), r.Errors[0])
		return 1
	}
	fmt.Fprintln(c.Stdout, "gateway.yml validates")
	if secretFail {
		return 1
	}
	return 0
}

// geteuid is os.Geteuid; the tests replace it.
var geteuid = os.Geteuid

// opnsenseRoot (R-CLI-89): converting a file needs nothing; --import-secrets writes into /etc/dmz and needs root.
func opnsenseRoot(a *cli.Args) cli.RootNeed {
	if a.Bool("import-secrets") {
		return cli.RootYes
	}
	return cli.RootNone
}

// checkSpec is `dmzctl migrate check --sense FILE [--verbose] [--no-live]` (R-MIG-17, Q-MIG-5 decision 6): the difference report of a cutover,
// read-only.
func checkSpec() *cli.Spec {
	return &cli.Spec{Name: "check", Root: cli.RootConfig, Help: "compare the *Sense export, gateway.yml and the running node",
		Desc: "Compares the OPNsense or pfSense export (as `migrate opnsense` would convert it), gateway.yml (`dmzctl -c FILE migrate check`, default /etc/dmz/gateway.yml) and the running node,\n" +
			"and lists every difference grouped by what needs action: CONFLICT, DIFFERS, MISSING, NOT LIVE, BY HAND, REVIEW, EXTRA, OK.\n" +
			"A node whose zone addresses are not the export's runs beside the box in service: then the report also lists what would disturb that box\n" +
			"(an address both hold, DHCP on, the HE tunnel on). Read-only: it writes, restarts and sends nothing. The live check needs root.\n" +
			"Exit 0 nothing to act on, 1 a row needs action, 2 an input cannot be read.",
		Flags: []*cli.Flag{
			{Names: []string{"--sense"}, Dest: "sense", Kind: cli.String, Required: true, Metavar: "FILE", Help: "the OPNsense or pfSense export (config.xml)"},
			{Names: []string{"--verbose"}, Dest: "verbose", Kind: cli.Bool, Help: "list the rows that match too"},
			{Names: []string{"--no-live"}, Dest: "no-live", Kind: cli.Bool, Help: "compare the two files only (no root needed)"},
		},
		Run: runCheck}
}

func runCheck(c *cli.Ctx, a *cli.Args) int {
	var live check.Live
	if !a.Bool("no-live") {
		if geteuid() != 0 {
			fmt.Fprintln(c.Stderr, "dmzctl migrate check: the live check reads the nft ruleset and needs root: run it with sudo, or give --no-live")
			return 2
		}
		live = check.NewNode("127.0.0.1:53", c.RP("/etc/kea/kea-dhcp4.conf"))
	}
	rep, err := check.Build(a.Str("sense"), c.ConfigPath(a), live)
	if err != nil {
		fmt.Fprintln(c.Stderr, "dmzctl migrate check:", err)
		return 2
	}
	fmt.Fprint(c.Stdout, rep.Text(a.Bool("verbose")))
	if rep.Failing() {
		return 1
	}
	return 0
}

// writeParallel writes gateway-parallel.yml, the converted file with the parallel defaults on the proposed own addresses (R-MIG-15, R-MIG-16),
// and prints the address list of both files beside the export's (R-MIG-19). The admin confirms by installing one of the two.
func writeParallel(c *cli.Ctx, out, converted string) error {
	exp, err := config.Parse([]byte(converted))
	if err != nil {
		return err
	}
	text, notes, err := parallel.Defaults(converted, parallel.Propose(exp))
	if err != nil {
		return err
	}
	path := filepath.Join(out, "gateway-parallel.yml")
	if err := os.WriteFile(path, []byte(text), 0o640); err != nil {
		return err
	}
	par, err := config.Parse([]byte(text))
	if err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "\naddresses (gateway.yml replaces the *Sense box; gateway-parallel.yml runs beside it):")
	rows := [][]string{{"  place", "*Sense", "gateway.yml", "gateway-parallel.yml"}}
	pa := map[string]parallel.Address{}
	for _, a := range parallel.Addresses(exp, par) {
		pa[a.Where] = a
	}
	for _, a := range parallel.Addresses(exp, exp) {
		own := orDash(pa[a.Where].Node)
		if pa[a.Where].Duplicate() {
			own += " (duplicate)"
		}
		node := a.Node
		if a.Duplicate() {
			node += " (duplicate of the *Sense box)"
		}
		rows = append(rows, []string{"  " + a.Where, orDash(a.Sense), orDash(node), own})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	fmt.Fprintf(c.Stdout, "wrote %s:\n", path)
	for _, n := range notes {
		fmt.Fprintf(c.Stdout, "  %s\n", n)
	}
	if errs := validate.Validate(par); len(errs) > 0 {
		fmt.Fprintf(c.Stdout, "  it does not validate yet (%d errors); first: %s\n", len(errs), errs[0])
	}
	fmt.Fprintln(c.Stdout, "  after the install: dmzctl migrate check --sense <the export> lists what still differs or conflicts")
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
