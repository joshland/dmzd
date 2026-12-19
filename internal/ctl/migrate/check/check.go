// SPDX-License-Identifier: GPL-2.0-only

// Package check is `dmzctl migrate check` (R-MIG-17, Q-MIG-5): the difference report of a cutover from OPNsense or pfSense. It compares the
// *Sense export (config.xml), the node's gateway.yml and the running node, and reports every difference, grouped by what needs action. It is
// read-only: it writes nothing, restarts nothing and sends nothing anywhere.
//
// The export side is what the migrator (dmzctl migrate opnsense, R-MIG-1) would write for that export, so a value means the same thing on both
// sides; what the migrator cannot write is listed from its report and, for the filter rules, from the export itself, one row per rule.
// The live side runs `ip`, `nft`, `birdc` and `systemctl`, reads the rendered Kea configuration and asks the node's resolver; it needs root.
//
// A node whose zone addresses are not the export's runs beside the box in service (Q-MIG-5 decision 1); the report then lists the parallel
// conflicts of gateway.yml (parallel.go).
package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

// Build reads both files and, with live set, the running system, and returns every row.
func Build(sensePath, cfgPath string, live Live) (*Report, error) {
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
	_, rep.Beside = beside(exp, dep)
	if len(rep.Beside) > 0 {
		for _, r := range conflicts(exp, dep) {
			rep.add(r)
		}
	}
	rows, probes := compare(exp, dep).rows()
	if live != nil {
		liveRows(rows, probes, live)
	}
	if len(rep.Beside) > 0 {
		besideBGP(rows)
	}
	if live != nil {
		for _, s := range services(dep) {
			st := live.Active(s[0])
			r := Row{V: OK, Area: "service", Key: s[0], YML: s[1], Live: st}
			if s[0] == "nftables.service" && st == "inactive" {
				// the apply enables nftables.service for the boot and loads the ruleset itself, never starting the unit
				if rs, err := live.Ruleset(); err == nil && strings.Contains(rs, "table inet dmz") {
					r.Live = "inactive by design (enabled for the boot; dmzd loaded table inet dmz)"
				} else {
					r.Live, r.V = "inactive, and table inet dmz is not loaded", NotLive
				}
			} else if st != "active" {
				r.V = NotLive
			}
			rep.add(r)
		}
	}
	for _, r := range rows {
		rep.add(r)
	}
	for _, r := range ruleRows(root, exp, dep, res.Rules) {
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
				rows[i].Live = "not held: this node is the standby (run `dmzctl migrate check` on the active node for the VIPs)"
			}
		}
	}
}

// besideBGP: beside the box in service, a BGP neighbour of the box comes up only when the peer also accepts this node's address (Q-MIG-5
// decision 3, "BGP neighbours kept, flagged"): a session that is not established is a REVIEW row, not NOT LIVE, and a matching one says so.
func besideBGP(rows []Row) {
	for i := range rows {
		r := &rows[i]
		if r.Area != "bgp" || !strings.HasPrefix(r.Key, "neighbor ") {
			continue
		}
		switch r.V {
		case NotLive:
			r.V, r.Why = Review, "beside the box in service: the session comes up when the peer also accepts this node's address"
		case OK:
			r.Why = "beside the box in service: the peer must also accept this node's address"
		}
	}
}
