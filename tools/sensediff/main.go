// SPDX-License-Identifier: GPL-2.0-only

// sense-diff is an admin utility for a cutover from OPNsense or pfSense to dmzd: it compares the *Sense export (config.xml), the node's
// gateway.yml and the running node, and reports every difference, grouped by what needs action. It is read-only: it writes nothing,
// restarts nothing and sends nothing anywhere.
//
//	go build -o sense-diff ./tools/sensediff
//	sudo ./sense-diff --sense config.xml [-c /etc/dmz/gateway.yml] [--verbose] [--no-live]
//
// The export side is what the migrator (dmzctl migrate opnsense, R-MIG) would write for that export, so a value means the same thing on both
// sides; what the migrator cannot write is listed from its report and, for the filter rules, from the export itself, one row per rule.
// The live side runs `ip`, `nft`, `birdc` and `systemctl`, reads the rendered Kea configuration and asks the node's resolver; it needs root.
//
// Exit status: 0 no differences, 1 a row DIFFERS, is MISSING or is NOT LIVE, 2 the inputs cannot be read.
//
// This is a tool, not a dmzd command: it is not packaged and cites no requirement of its own.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

func main() { os.Exit(cli(os.Args[1:], os.Stdout, os.Stderr)) }

func cli(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sense-diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sense := fs.String("sense", "", "the OPNsense or pfSense export (config.xml), required")
	cfg := fs.String("c", config.Path(os.Getenv), "the node's gateway.yml")
	noLive := fs.Bool("no-live", false, "compare the files only; do not read the running system")
	verbose := fs.Bool("verbose", false, "list the OK rows too")
	dnsServer := fs.String("dns-server", "127.0.0.1:53", "the resolver the DNS overrides are asked at")
	kea := fs.String("kea", "/etc/kea/kea-dhcp4.conf", "the rendered Kea configuration")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *sense == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: sense-diff --sense config.xml [-c gateway.yml] [--verbose] [--no-live]")
		return 2
	}
	var live Live
	if !*noLive {
		if os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "sense-diff: the live check reads the nft ruleset and needs root: run it with sudo, or give --no-live")
			return 2
		}
		live = newNode(*dnsServer, *kea)
	}
	rep, err := build(*sense, *cfg, live)
	if err != nil {
		fmt.Fprintln(stderr, "sense-diff:", err)
		return 2
	}
	fmt.Fprint(stdout, rep.Text(*verbose))
	if rep.Failing() {
		return 1
	}
	return 0
}

// build reads both files and, with live set, the running system, and returns every row.
func build(sensePath, cfgPath string, live Live) (*Report, error) {
	xb, err := os.ReadFile(sensePath)
	if err != nil {
		return nil, err
	}
	res, err := opnsense.Convert(xb, opnsense.Options{Source: filepath.Base(sensePath)})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sensePath, err)
	}
	exp, err := config.Parse([]byte(res.YAML))
	if err != nil {
		return nil, fmt.Errorf("the migrator's output does not parse: %w", err)
	}
	dep, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	root, err := parseXML(xb)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sensePath, err)
	}
	host, _ := os.Hostname()
	rep := &Report{Product: res.Report.Product, Source: sensePath, Config: cfgPath, Host: host, LiveChecked: live != nil}
	if rep.Product == "" {
		rep.Product = "OPNsense"
	}
	rows, probes := compare(exp, dep).rows()
	if live != nil {
		liveRows(rows, probes, live)
		for _, s := range services(dep) {
			st := live.Active(s[0])
			r := Row{V: OK, Area: "service", Key: s[0], YML: s[1], Live: st}
			if st != "active" {
				r.V = NotLive
			}
			rep.add(r)
		}
	}
	for _, r := range rows {
		rep.add(r)
	}
	for _, r := range ruleRows(root, dep) {
		rep.add(r)
	}
	for _, r := range migratorRows(res.Report) {
		rep.add(r)
	}
	return rep, nil
}

// liveRows runs the probe of every row that gateway.yml has. A row that matched the export and is not live becomes NOT LIVE; a row that differs
// keeps DIFFERS and says what is live. The HA virtual addresses are forgiven together when the node holds none of them (the standby).
func liveRows(rows []Row, probes []probe, live Live) {
	vips, held := []int{}, 0
	for i := range rows {
		if probes[i] == nil {
			continue
		}
		seen, ok := probes[i](live)
		rows[i].Live = seen
		if rows[i].Area == "ha" {
			vips = append(vips, i)
			if ok {
				held++
			}
		}
		if !ok && (rows[i].V == OK || rows[i].V == Extra) {
			rows[i].V = NotLive
		}
	}
	if held == 0 {
		for _, i := range vips {
			if rows[i].V == NotLive && !strings.HasPrefix(rows[i].Live, "cannot read") {
				rows[i].V = OK
				rows[i].Live = "not held: this node is the standby (run sense-diff on the active node for the VIPs)"
			}
		}
	}
}
