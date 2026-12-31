// SPDX-License-Identifier: GPL-2.0-only

// Package doctor is `dmzctl doctor` (Q-CLI-14): the baseline checks of a node and its HA pair. It is read-only. Each finding is ok, warn or defect; a
// defect with an alert id is an alert (docs/admin/ALERT-CATALOGUE.md). It never repairs anything: a tunnel key that differs between the HA nodes is fixed by hand,
// because the difference may be malfeasance or a disaster recovery (Q-CLI-14, Q-HA-8).
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/addrwatch"
	"math"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/boothealth"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/migrate"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/provision"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	"git.ashbyte.com/Firewallers/dmzd/internal/dnsnames"
	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ctstat"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/drift"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/lldp"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func init() {
	cli.Register(&cli.Spec{
		Name: "doctor", Root: cli.RootYes,
		Help: "baseline checks of the node and its HA pair; alerts on defects (read-only)",
		Desc: "Exit 0: every check passes. Exit 1: warnings only. Exit 2: at least one defect (an alert). A key that differs between the HA nodes is reported as " +
			"AL-HA-11 and is fixed by hand.",
		Flags: []*cli.Flag{
			{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "print the findings as JSON"},
			{Names: []string{"--no-probe"}, Dest: "no_probe", Kind: cli.Bool, Help: "send no packets: read the MTUs of the links only (no DF ping sweeps, no internet probe)"},
			cli.ColorFlag(), // R-DOC-11
		},
		Run: Run,
	})
}

// Level is the outcome of one check.
type Level string

const (
	OK     Level = "ok"
	Warn   Level = "warn"
	Defect Level = "defect"
)

// Finding is one check's outcome. Alert is the docs/admin/ALERT-CATALOGUE.md id when the outcome is an alert ("" when there is none yet).
type Finding struct {
	Check string `json:"check"`
	Level Level  `json:"level"`
	Alert string `json:"alert,omitempty"`
	Text  string `json:"text"`
}

// Env is what the checks read. PeerKeys returns the HA peer's tunnel public-key digests; nil skips the comparison.
type Env struct {
	Root           string // DMZ_ROOT, from the entry point (A-7)
	ConfigPath     string
	PeerKeys       func() (map[string]string, error)
	NamesReconcile func() error                                     // Q-DNS-6: the doctor asks the lease-names daemon to reconcile with Kea (a repair trigger, never a timer); nil skips; an absent daemon is not an error
	PeerShared     func() (api.Shared, error)                       // the peer's shared sections (Q-HA-12: the drift alarm); nil skips the drift and sync checks
	PeerZones      func() (api.ZoneSet, error)                      // the peer's shared zone keys (Q-HA-11); nil skips the comparison
	PeerFacts      func() (pairing.PairFacts, error)                // the peer's salted machine-id hash and HA interface name (R-SW-40); nil skips the check
	MTU            *MTUEnv                                          // the MTU checks (Q-NET-4, R-DOC-1); nil skips them. The daemon's doctor report passes nil: it never sends a probe
	LLDP           func() ([]lldp.Neighbour, error)                 // R-LINK-16: this node's LLDP neighbours; nil skips the neighbour lines
	PeerLLDP       func() ([]lldp.Neighbour, error)                 // the peer's, to compare the two nodes' cabling (AL-LINK-3); nil skips the comparison
	PeerClock      func() (offset, rtt float64, err error)          // the peer's clock minus this node's, corrected for the round trip (R-HA-34); nil skips the check
	Chronyc        Chronyc                                          // R-TIME-13: asks chronyd for tracking and sources; nil skips the time check
	InputChain     func() (string, error)                           // Q-RTG-2: the loaded input chain of table inet dmz, for the BGP admit rules; nil skips the check
	ResolvedActive func() bool                                      // R-CLI-67: whether systemd-resolved is active; nil skips the check
	DaemonActive   func() bool                                      // R-CLI-107: whether dmzd.service is active; nil skips the check (the daemon's own report)
	Boot           func() *boothealth.Report                        // R-DOC-8: the boot check of the current boot; nil skips the boot section
	WANLease       func(*model.Model) (alerts.WANLease, bool)       // R-ALERT-10: the DHCP WAN's lease on the node that should hold it; nil skips the check
	Uplink         func(*model.Model) ([]alerts.UplinkTarget, bool) // R-ALERT-14: one round of the wan.monitor pings, false when it is off or the WAN is not here (--no-probe: nil result, false); nil skips
	Duplicates     func(*model.Model) ([]alerts.Duplicate, bool)    // R-ALERT-11: this node's addresses another MAC answers for, and whether it probed (--no-probe: no); nil skips

	// Replication reads this node's conntrackd counts and the peer's (R-HA-36); nil skips the comparison.
	Replication func(*model.Model) (ctstat.Stats, *api.ConntrackCounts, error)
	// DHCPVIPSenders reads the loaded ruleset's senders of DHCP to a LAN VIP (R-DHCP-15); nil skips the check.
	DHCPVIPSenders func() ([]metrics.DHCPVIPSender, error)
	// NatLeaks reads the conntrack entries that leave the WAN without NAT and the nat_leak counter (R-NAT-10); nil skips the check.
	NatLeaks func(natleak.Scope) (NatLeakState, error)
}

// Diagnose runs every check and returns the findings in order.
// R-DOC-12: the HA baseline on a node of a pair
func Diagnose(env Env) []Finding {
	if env.NamesReconcile != nil { // Q-DNS-6: running the doctor is a reconcile trigger of the names daemon; its answer is not a finding (the daemon may not run here)
		_ = env.NamesReconcile()
	}
	layout := append(checkSecretLayout(env.ConfigPath), checkZones(env.ConfigPath)...)
	layout = append(layout, checkUpgrade(env.ConfigPath)...)
	m, err := status.LoadModel(env.ConfigPath)
	if err != nil {
		first, _, _ := strings.Cut(err.Error(), "\n")
		out := append(layout, checkAccounts(env.Root)...) // a bare box has no valid config, and that is where the installer account lives
		out = append(out, Finding{Check: "config", Level: Defect, Text: first + " (the other checks need a valid config; run dmzctl validate)"})
		for _, ln := range strings.Split(err.Error(), "\n") { // Q-RTG-2: gateway.yml may be edited by hand: a BGP neighbor the firewall cannot admit is named on its own, not only as the first error
			if strings.Contains(ln, "the firewall cannot admit this neighbor") {
				out = append(out, Finding{Check: "routing.bgp-admit", Level: Defect, Alert: "AL-RTG-2", Text: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "-"))})
			}
		}
		return out
	}
	out := append(layout, Finding{Check: "config", Level: OK, Text: "valid"})
	out = append(out, checkAccounts(env.Root)...)
	if m.Ha == nil {
		out = append(out, Finding{Check: "ha", Level: OK, Text: "not enabled: the HA checks do not apply"})
	} else {
		out = append(out, checkGuard(env.Root)...)
		out = append(out, checkVRRP(env.Root)...)
		out = append(out, checkSecrets(env.Root, m)...)
		out = append(out, checkPeerKeys(env, m)...)
		out = append(out, checkPeerZones(env)...)
		out = append(out, checkPeerPair(env, m)...)
		out = append(out, checkPeerClock(env)...)
		out = append(out, checkPeerDrift(env)...)
		out = append(out, checkReplication(env, m)...) // R-HA-36
		out = append(out, checkDHCPToVIP(env, m)...)   // R-DHCP-15
	}
	out = append(out, checkNatLeak(env, m)...) // R-NAT-10
	out = append(out, checkKeys(env.Root, m)...)
	out = append(out, checkNetworkdKeys(env.Root, m)...) // R-DOC-10
	out = append(out, checkSecretsUnset(env.Root, env.ConfigPath)...)
	out = append(out, checkHook(env.Root, m)...)
	out = append(out, checkTime(env, m)...)
	out = append(out, checkBGPAdmit(env, m)...)
	out = append(out, checkSysctl(m)...)
	out = append(out, checkResolvedStub(env, m)...)
	out = append(out, checkDaemon(env)...)
	out = append(out, checkApplied(env)...)
	out = append(out, checkReleased(env.Root)...)
	out = append(out, checkEmergency(env.Root, time.Now())...)
	out = append(out, checkProvision(env.Root, time.Now())...)
	out = append(out, checkBoot(env)...)
	out = append(out, checkWANLease(env, m)...)
	out = append(out, checkUplink(env, m)...)
	out = append(out, checkDuplicates(env, m)...)
	out = append(out, checkDDNS(env.Root, m)...)
	out = append(out, checkLLDPWan(m)...)             // R-LINK-14, AL-LINK-1
	out = append(out, checkLLDPNeighbours(env, m)...) // R-LINK-16, AL-LINK-2, AL-LINK-3
	out = append(out, checkNICTune(env.Root)...)      // R-NET-16, AL-NET-10
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out = append(out, DiagnoseMTU(ctx, env.MTU, m)...)
	return out
}

// checkWANLease is AL-WAN-2 as a doctor line (R-ALERT-10, Q-ALERT-4): a defect at once, where the engine waits 30 s.
// R-DOC-9, R-ALERT-10
func checkWANLease(env Env, m *model.Model) []Finding {
	if env.WANLease == nil {
		return nil
	}
	f, ok := env.WANLease(m)
	switch {
	case !ok:
		return nil
	case !f.Holder:
		return []Finding{{Check: "wan.lease", Level: OK, Text: "the WAN " + f.Wan + " is held by the peer (this node stands by)"}}
	case f.Lease:
		return []Finding{{Check: "wan.lease", Level: OK, Text: "the WAN " + f.Wan + " has its DHCP lease"}}
	}
	c := alerts.WANLeaseConds(f)[0]
	return []Finding{{Check: "wan.lease", Level: Defect, Alert: c.ID, Text: c.Reason}}
}

// checkUplink is AL-WAN-4 as a doctor line (R-ALERT-14, Q-NET-8): one round of the `wan.monitor` pings, a defect at once when no target answers where the engine
// waits down_after, and a warning that names the silent targets when only some do.
func checkUplink(env Env, m *model.Model) []Finding {
	if env.Uplink == nil || m.Wan == nil || m.Wan.Monitor == nil {
		return nil
	}
	ts, ok := env.Uplink(m)
	if !ok {
		return nil
	}
	if len(ts) == 0 {
		return []Finding{{Check: "wan.monitor", Level: Warn, Text: "wan.monitor is on but no target resolves (no default route on the WAN, no lease DNS server?)"}}
	}
	if c := alerts.UplinkConds(m.Wan.Name, m.Wan.Monitor.DownAfter, ts); len(c) > 0 {
		return []Finding{{Check: "wan.monitor", Level: Defect, Alert: c[0].ID, Text: c[0].Reason}}
	}
	var silent []string
	for _, t := range ts {
		if !t.Up {
			silent = append(silent, t.Kind+" "+t.Addr)
		}
	}
	if len(silent) > 0 {
		return []Finding{{Check: "wan.monitor", Level: Warn, Text: "some uplink targets do not answer: " + strings.Join(silent, ", ") + " (the others do, so the uplink works)"}}
	}
	return []Finding{{Check: "wan.monitor", Level: OK, Text: fmt.Sprintf("all %d uplink target(s) answer", len(ts))}}
}

// checkDDNS is AL-DDNS-1 as a doctor line (R-DNS-30, Q-DNS-13): a warning per name whose last update failed, at once where the engine waits 15 minutes.
func checkDDNS(root string, m *model.Model) []Finding {
	if len(m.DDNS) == 0 {
		return nil
	}
	if m.DDNSOff {
		return []Finding{{Check: "ddns", Level: OK, Text: "dynamic DNS is off (ddns.enabled: false): the names are not updated"}}
	}
	fs, ok := addrwatch.DDNSFailures(root, m)
	if !ok {
		return []Finding{{Check: "ddns", Level: OK, Text: "this node is not the HA master: the master updates the names"}}
	}
	if len(fs) == 0 {
		return []Finding{{Check: "ddns", Level: OK, Text: fmt.Sprintf("%d name(s); no update failed (dmzctl ddns status)", len(m.DDNS))}}
	}
	var out []Finding
	for _, c := range alerts.DDNSConds(fs) {
		out = append(out, Finding{Check: "ddns", Level: Warn, Alert: c.ID, Text: c.Reason})
	}
	return out
}

// checkDuplicates is AL-NET-9 as a doctor line (R-ALERT-11, Q-ALERT-4): one defect per address another MAC answers for.
func checkDuplicates(env Env, m *model.Model) []Finding {
	if env.Duplicates == nil {
		return nil
	}
	ds, probed := env.Duplicates(m)
	if !probed {
		return nil
	}
	conds := alerts.DuplicateConds(ds)
	if len(conds) == 0 {
		return []Finding{{Check: "net.duplicate", Level: OK, Text: "no other machine answers for this node's addresses"}}
	}
	var out []Finding
	for _, c := range conds {
		out = append(out, Finding{Check: "net.duplicate", Level: Defect, Alert: c.ID, Text: c.Reason})
	}
	return out
}

// checkSecretsUnset is the Q-SEC-4 warning (R-API-11): a secret file the configuration references that holds no value yet. The answer is the presence one of
// GET /v1/secrets (set, never content), and the text names the way in: dmzctl secret set (or PUT /v1/secrets/KEY, the dmz_secret resource). A warning, not a defect:
// the secret may be supplied before the apply that needs it.
func checkSecretsUnset(root, cfgPath string) []Finding {
	b, err := config.ReadFile(cfgPath)
	if err != nil {
		return nil
	}
	doc, err := config.Parse(b)
	if err != nil || doc == nil {
		return nil
	}
	var out []Finding
	for _, ref := range secretfiles.Needed(doc) {
		if p := secretfiles.PresenceOf(ref, paths.RP(root, ref.Path)); !p.Set {
			out = append(out, Finding{Check: "secrets.unset", Level: Warn,
				Text: fmt.Sprintf("%s (%s) has no value yet (%s): supply it with dmzctl secret set (PUT /v1/secrets/%s, the dmz_secret resource)", ref.Key, ref.Path, p.Status, ref.Key)})
		}
	}
	return out
}

// checkZones is the R-CFG-62 row (Q-CFG-12): a zone whose dhcp is in both node.yml and dmzd.yml runs with dmzd.yml's, and the admin is told to remove the
// node.yml copy (the next write of the configuration moves it). A warning: the box runs as configured.
func checkZones(cfgPath string) []Finding {
	_, warns, err := config.ReadFileWarn(cfgPath)
	var legacy *config.LegacyAfterSplitError
	if errors.As(err, &legacy) { // Q-CFG-13: a gateway.yml changed after the split; every apply refuses until it is moved
		return []Finding{{Check: "config.legacy", Level: Defect, Text: err.Error()}}
	}
	if err != nil {
		return nil
	}
	var out []Finding
	for _, w := range warns {
		check := "config.zones"
		switch {
		case config.IsLegacyWarning(w): // Q-CFG-13: a leftover gateway.yml
			check = "config.legacy"
		case strings.Contains(w, "("+config.HATimingKey+")"): // R-CFG-63: an HA timing value in both files
			check = "config.ha_timing"
		case strings.Contains(w, "("+config.HASharedKey+")"): // R-CFG-66: a shared HA key (vip, vrid, ...) in both files
			check = "config.ha_shared"
		case strings.Contains(w, "schema_version is"): // R-CFG-68: the two files at two schema numbers
			check = "config.upgrade"
		}
		out = append(out, Finding{Check: check, Level: Warn, Text: w})
	}
	return out
}

// schemaOfConfig is the schema of the configuration at path (absent: 1; 0 when it cannot be read).
func schemaOfConfig(path string) int64 {
	b, err := config.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := config.Parse(b)
	if err != nil {
		return 0
	}
	m, ok := v.(*config.Map)
	if !ok {
		return 1
	}
	sv, has := m.Get("schema_version")
	if !has {
		return 1
	}
	n, _ := sv.(int64)
	return n
}

// checkUpgrade is the R-MIG-28 row (Q-CFG-19): a schema step still pending is a warning (the box runs as configured; `dmzctl migrate upgrade` does
// it), a manual one names its command, and a file written by a newer dmzd is a defect (dmzd refuses it).
func checkUpgrade(cfgPath string) []Finding {
	if !config.SplitLayout(cfgPath) { // a one-file box is R-CFG-61's: its next apply splits it, and the package's post-upgrade does the rest
		return nil
	}
	steps, err := migrate.Pending(cfgPath)
	if errors.Is(err, migrate.ErrNoConfig) {
		return nil
	}
	if err != nil {
		if strings.Contains(err.Error(), "the schema of a newer dmzd") {
			return []Finding{{Check: "config.upgrade", Level: Defect, Text: err.Error()}}
		}
		return nil // a file that does not load is the config row's
	}
	var out []Finding
	for _, s := range steps {
		text := s.What + ": dmzctl migrate upgrade (" + s.Requirement + ")"
		if !s.Automatic {
			text = s.What + ": run " + s.Command + ", then dmzctl migrate upgrade (" + s.Requirement + ")"
		}
		out = append(out, Finding{Check: "config.upgrade", Level: Warn, Text: text})
	}
	return out
}

// checkSecretLayout is the R-SEC-41 row for an install from before Q-SEC-3: a config that names one of the old flat secret files (/etc/dmz/ha.secret, ...)
// is refused by the validator, and this says why and what to run. Nothing is moved here (the doctor is read-only).
func checkSecretLayout(cfgPath string) []Finding {
	b, err := config.ReadFile(cfgPath)
	if err != nil {
		return nil
	}
	doc, err := config.Parse(b)
	if err != nil || doc == nil {
		return nil
	}
	var out []Finding
	for _, ref := range secretfiles.Needed(doc) {
		if to, ok := secretfiles.Legacy(ref.Pattern, ref.Path); ok {
			out = append(out, Finding{Check: "secrets.layout", Level: Defect,
				Text: fmt.Sprintf("%s names %s, the flat layout of before 1.33.6; secret files now live directly in %s (R-SEC-41): run dmzctl secret migrate (the package does it at upgrade), then dmzctl apply", ref.Key, ref.Path, to[:strings.LastIndex(to, "/")]+"/")})
		}
	}
	return out
}

// checkHook is the R-DNSN-13 row: with lease names on, Kea's run_script entry names /usr/share/kea/scripts/kea-leaselink and nothing falls back to anything else, so a
// missing or non-executable binary means Kea starts no hook and no lease name is ever heard (AL-DNSN-1). The package installs the binary.
func checkHook(root string, m *model.Model) []Finding {
	if !m.V2 || len(m.DhcpLans()) == 0 || !leasezones.FromModel(m).Registers() {
		return nil
	}
	p := paths.RP(root, paths.KeaHookBinary)
	st, err := os.Stat(p)
	switch {
	case err != nil:
		return []Finding{{Check: "dns.hook", Level: Defect, Alert: "AL-DNSN-1", Text: fmt.Sprintf("lease names are on but the Kea hook %s is missing (%v); Kea's run_script cannot start it, so no lease name reaches the names daemon until the package that installs it (dmzd) is installed", paths.KeaHookBinary, err)}}
	case !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0:
		return []Finding{{Check: "dns.hook", Level: Defect, Alert: "AL-DNSN-1", Text: fmt.Sprintf("lease names are on but %s is not an executable file (mode %v): chmod 0755 it or reinstall the dmzd package", paths.KeaHookBinary, st.Mode())}}
	}
	return []Finding{{Check: "dns.hook", Level: OK, Text: paths.KeaHookBinary + " is installed and executable"}}
}

// checkApplied is the R-CLI-61 warning: gateway.yml changed since the last confirmed apply (or was never applied). The doctor reads two files and never fails on them.
func checkApplied(env Env) []Finding {
	m, _ := managed.Read(env.Root)
	w := applied.Wording(applied.Check(env.ConfigPath, paths.RP(env.Root, applied.File)), m != nil)
	if w == "" {
		return nil
	}
	return []Finding{{Check: "config.applied", Level: Warn, Text: w}}
}

// checkReleased is the R-CLI-57 row: a box was released from Terraform by `dmzctl unmanage` and nobody has adopted it again (a new Terraform apply writes the
// marker and clears the record). A warning: the release is deliberate, but Terraform's view of the box is now wrong.
func checkReleased(root string) []Finding {
	r, err := managed.Released(root)
	if err != nil || r == nil {
		return nil
	}
	return []Finding{{Check: "managed.released", Level: Warn,
		Text: "this box was released from Terraform on " + r.At.UTC().Format(time.RFC3339) + " (dmzctl unmanage) and has not been adopted again: Terraform no longer owns it"}}
}

// checkEmergency is the R-DOC-7 row: an emergency listener (R-CLI-58) is a way in from outside the configured networks, so while it is open the doctor says so,
// naming the address, the source network and the time left. No row when none is open.
func checkEmergency(root string, now time.Time) []Finding {
	st := emergency.ReadStatus(paths.RP(root, paths.EmergencyFile), now)
	if !st.Open {
		return nil
	}
	return []Finding{{Check: "emergency", Level: Defect,
		Text: fmt.Sprintf("CRITICAL: an emergency API listener is open on %s:%d for %s, %d min left; close it with `dmzctl emergency off` as soon as the work is done (R-CLI-58)",
			st.Address, st.Port, st.From, (st.SecondsLeft+59)/60)}}
}

// checkProvision is the warning of R-CLI-73: bootstrap provisioning mode (ssh, webbs on the management address, the installer account) is on until the box
// is configured. No row when it is off.
func checkProvision(root string, now time.Time) []Finding {
	st := provision.ReadState(root)
	if st == nil {
		return nil
	}
	text := "provisioning mode is on until " + st.Expires.UTC().Format(time.RFC3339) + ": dmzctl provision off when the box is configured"
	if !now.Before(st.Expires) {
		text = "provisioning mode is past its expiry (" + st.Expires.UTC().Format(time.RFC3339) + ") and still on: dmzctl provision off"
	}
	return []Finding{{Check: "provision", Level: Warn, Text: text}}
}

// checkAccounts is the R-DOC-7 row of R-SEC-44: the `installer` account (default password, console login) is a serious security bug while it exists, so a
// critical finding; the `probe` login is a warning. No row when neither exists.
func checkAccounts(root string) []Finding {
	var out []Finding
	if installer.AccountExists(root, installer.InstallerUser) {
		out = append(out, Finding{Check: "account.installer", Level: Defect,
			Text: "CRITICAL: the installer account exists (default password, console login): this is a serious security bug on a box in use; remove it with `dmzctl installer disable` (R-SEC-44)"})
	}
	if installer.AccountExists(root, installer.ProbeUser) {
		out = append(out, Finding{Check: "account.probe", Level: Warn,
			Text: "the probe login exists (ssh key, read-only facts): remove it with `dmzctl probe disable` when the workstation has read the box (R-SEC-44)"})
	}
	return out
}

// checkSysctl is the Q-CFG-4 row: dangerous sysctl keys in effect (the same rows as `dmzctl host check`; always a warning, never a defect).
func checkSysctl(m *model.Model) []Finding {
	var out []Finding
	for _, r := range host.SysctlRows(m) {
		out = append(out, Finding{Check: "sysctl", Level: Warn, Text: r.Detail})
	}
	return out
}

// checkDaemon is the R-CLI-107 row: dmzd.service is not running on a configured box, so `dmzctl apply` runs in-process, with no rollback timer and
// confirmed at once, where with the daemon the same command arms a rollback. A warning, never a defect.
func checkDaemon(env Env) []Finding {
	if env.DaemonActive == nil || env.DaemonActive() {
		return nil
	}
	return []Finding{{Check: "dmzd", Level: Warn, Text: "dmzd.service is not running: dmzctl apply runs in-process, with no rollback timer and confirmed at once; with the daemon the same command arms a rollback. systemctl enable --now dmzd.service (R-CLI-107)"}}
}

// checkResolvedStub is the R-CLI-67 row: dns is on, systemd-resolved is still active and /etc/resolv.conf points at its stub. A warning, never a defect.
func checkResolvedStub(env Env, m *model.Model) []Finding {
	if env.ResolvedActive == nil || !env.ResolvedActive() || !host.ResolvConfIsStub(env.Root) {
		return nil
	}
	for _, l := range m.Lans {
		if l.Dns.Enabled {
			return []Finding{{Check: "dns.resolved", Level: Warn, Text: "systemd-resolved is active and /etc/resolv.conf points at its stub while dmzd serves DNS (dnsdist): this box resolves through resolved, not through dnsdist. systemctl disable --now systemd-resolved.service, then write a plain /etc/resolv.conf (R-CLI-67)"}}
		}
	}
	return nil
}

// checkGuard reads the HA guard's status file (the guard writes it every few seconds).
func checkGuard(root string) []Finding {
	b, err := os.ReadFile(paths.RP(root, paths.HAGuardFile))
	if err != nil {
		return []Finding{{Check: "ha.guard", Level: Warn, Text: "no guard status file (" + paths.HAGuardFile + "): is dmz-ha-guard running?"}}
	}
	var j struct {
		Phase   string `json:"phase"`
		Ready   bool   `json:"ready"`
		Reason  string `json:"reason"`
		Damping struct {
			Alarms []struct {
				ID       string `json:"id"`
				Subject  string `json:"subject"`
				Operator bool   `json:"operator"`
			} `json:"alarms"`
		} `json:"damping"`
		Clock struct {
			Alarms []struct {
				ID      string `json:"id"`
				Subject string `json:"subject"`
			} `json:"alarms"`
		} `json:"clock"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return []Finding{{Check: "ha.guard", Level: Warn, Text: "the guard status file is not JSON: " + err.Error()}}
	}
	// R-HA-25, R-HA-30: the guard's alarms are findings of their own, beside the phase finding
	var alarms []Finding
	for _, a := range j.Damping.Alarms {
		switch a.ID {
		case "AL-HA-25":
			alarms = append(alarms, Finding{Check: "ha.flap", Level: Warn, Alert: a.ID,
				Text: "flapping: " + a.Subject + " goes down and up repeatedly and is held not-up for decisions (`dmzctl ha status` shows the penalty and the time to reuse)"})
		case "AL-HA-30":
			lvl := Defect
			if a.Operator { // Q-HA-41
				lvl = Warn
			}
			alarms = append(alarms, Finding{Check: "ha.rolerate", Level: lvl, Alert: a.ID,
				Text: "the role-change rate limit tripped: this node no longer initiates automatic takeback until the cool-down ends or `dmzctl ha rate-reset` (find the cause with `dmzctl ha history`)"})
		}
	}
	for _, a := range j.Clock.Alarms { // R-HA-34
		if a.ID == "AL-HA-31" {
			alarms = append(alarms, Finding{Check: "ha.clock", Level: Defect, Alert: a.ID,
				Text: fmt.Sprintf("the HA peer's clock differs from this node's by more than %.0f s (%s): the pair's clocks must agree (frames are refused beyond 10 s); `dmzctl ha status` shows the offset; check chrony on both nodes (`chronyc tracking`)", drift.RaiseAt, a.Subject)})
		}
	}
	// R-SW-29, R-HA-41: the witness and the links, with the alert engine's own conditions (alerts.GuardConds)
	for _, k := range alerts.GuardConds(b) {
		lvl, check := Warn, "ha.witness"
		if strings.HasPrefix(k.ID, "AL-HA-") {
			check = "ha.links"
		}
		if k.Severity == "critical" {
			lvl = Defect
		}
		if k.ID == "AL-HA-18" { // information: the peer is stopping on purpose
			check, lvl = "ha.peer", OK
		}
		alarms = append(alarms, Finding{Check: check, Level: lvl, Alert: k.ID, Text: k.Reason})
	}
	// Q-HA-54 A: the peer heard with another heartbeat key (split guard), with the alert engine's own condition
	if kb, err := os.ReadFile(paths.RP(root, paths.HAKeyMismatch)); err == nil {
		for _, k := range alerts.KeyMismatchConds(kb, time.Now()) {
			alarms = append(alarms, Finding{Check: "ha.key", Level: Defect, Alert: k.ID, Text: k.Reason})
		}
	}
	// R-HA-58: the failover's files the guard holds in memory, with the alert engine's own condition (alerts.PinConds)
	if pb, err := os.ReadFile(paths.RP(root, paths.HAPinFile)); err == nil {
		pin := Finding{Check: "ha.pin", Level: OK, Text: "every file a failover runs is held in memory (" + paths.HAPinFile + ")"}
		for _, k := range alerts.PinConds(pb) {
			pin = Finding{Check: "ha.pin", Level: Warn, Alert: k.ID, Text: k.Reason}
		}
		alarms = append(alarms, pin)
	}
	return append(guardPhase(j.Phase, j.Ready, j.Reason), alarms...)
}

func guardPhase(phase string, ready bool, why string) []Finding {
	var j struct {
		Phase  string
		Ready  bool
		Reason string
	}
	j.Phase, j.Ready, j.Reason = phase, ready, why
	switch {
	case j.Phase == "link_down":
		return []Finding{{Check: "ha.guard", Level: Defect, Alert: "AL-HA-2",
			Text: "the HA link is broken but the peer is alive on another path (the LAN, or a link-local path): phase link_down, this node holds and does not contest the VIP until the HA link is back" + reason(j.Reason)}}
	case j.Ready:
		return []Finding{{Check: "ha.guard", Level: OK, Text: "phase " + j.Phase + ", ready"}}
	default:
		return []Finding{{Check: "ha.guard", Level: Warn, Text: "phase " + j.Phase + ", not ready" + reason(j.Reason)}}
	}
}

// checkVRRP reads the keepalived state the notify script writes.
func checkVRRP(root string) []Finding {
	b, err := os.ReadFile(paths.RP(root, paths.HAStateFile))
	if err != nil {
		return []Finding{{Check: "ha.vrrp", Level: Warn, Text: "no VRRP state file (" + paths.HAStateFile + "): keepalived has not reported yet"}}
	}
	switch s := strings.TrimSpace(string(b)); s {
	case "MASTER", "BACKUP":
		return []Finding{{Check: "ha.vrrp", Level: OK, Text: "VRRP " + s}}
	case "FAULT":
		if holdflag.On(paths.RP(root, paths.HAHeldFile)) { // R-HA-59: FAULT on purpose; AL-HA-35 (information) says so
			return []Finding{{Check: "ha.vrrp", Level: OK, Alert: "AL-HA-35", Text: "VRRP FAULT on purpose: held (`dmzctl ha hold on`), no shared address on this node"}}
		}
		return []Finding{{Check: "ha.vrrp", Level: Defect, Alert: "AL-HA-20", Text: "VRRP state FAULT: this node carries no traffic"}}
	default:
		return []Finding{{Check: "ha.vrrp", Level: Warn, Text: "unknown VRRP state " + fmt.Sprintf("%q", s)}}
	}
}

// checkSecrets: the HA secret and the sync key are root-only files (mode 0600).
func checkSecrets(root string, m *model.Model) []Finding {
	var out []Finding
	files := []struct{ check, path string }{{"ha.secret", m.Ha.SecretFile}}
	if m.Ha.Shared != nil && m.Ha.Shared.SyncKeyFile != "" {
		files = append(files, struct{ check, path string }{"ha.sync-key", m.Ha.Shared.SyncKeyFile})
	}
	for _, f := range files {
		if f.path == "" {
			continue
		}
		out = append(out, checkMode(f.check, paths.RP(root, f.path), 0o600))
	}
	return out
}

// checkKeys: every tunnel has its private key (mode 0600) and its public key. The conditions are the alert engine's (alerts.WGKeyConds): a missing
// or unsafe key is a defect with its AL-WG id, since the tunnel cannot come up or its key can be read by others.
func checkKeys(root string, m *model.Model) []Finding {
	var kts []alerts.KeyTunnel
	for _, t := range m.Tunnels() {
		kts = append(kts, keyTunnel(root, t))
	}
	if len(kts) == 0 {
		return []Finding{{Check: "keys", Level: OK, Text: "no tunnels"}}
	}
	conds := alerts.WGKeyConds(kts)
	var out []Finding
	for _, t := range kts {
		mine := condsFor(conds, t.Name)
		if len(mine) == 0 {
			out = append(out, Finding{Check: "key " + t.Name, Level: OK, Text: "private key 0600 and public key present"})
		}
		for _, c := range mine {
			out = append(out, Finding{Check: "key " + t.Name, Level: levelOf(c), Alert: c.ID, Text: c.Reason})
		}
	}
	return out
}

func keyTunnel(root string, t *model.Tunnel) alerts.KeyTunnel {
	return alerts.KeyTunnel{Name: t.Name, Private: paths.RP(root, t.KeyDir()+"/private.key"), Public: paths.RP(root, t.KeyDir()+"/public.key")}
}

// levelOf maps an alert's severity to the doctor's level: a warning-severity alert is a warning, everything else a defect (as the engine shows it).
func levelOf(c alerts.Cond) Level {
	if c.Severity == "warning" {
		return Warn
	}
	return Defect
}

func condsFor(conds []alerts.Cond, subject string) []alerts.Cond {
	var out []alerts.Cond
	for _, c := range conds {
		if c.Subject == subject {
			out = append(out, c)
		}
	}
	return out
}

// checkPeerKeys compares each tunnel's public-key digest with the HA peer's, with the alert engine's condition (alerts.HAKeyConds, AL-HA-11). Doctor
// reports the difference at once as a defect; the engine raises it after the hold.
func checkPeerKeys(env Env, m *model.Model) []Finding {
	if env.PeerKeys == nil {
		return []Finding{{Check: "ha.keys", Level: Warn, Text: "the tunnel keys were not compared with the peer (no peer client)"}}
	}
	peer, err := env.PeerKeys()
	if err != nil {
		return []Finding{{Check: "ha.keys", Level: Warn, Text: "cannot compare tunnel keys with the peer: " + err.Error()}}
	}
	local, err := api.PublicKeyDigests(env.Root, env.ConfigPath)
	if err != nil {
		return []Finding{{Check: "ha.keys", Level: Warn, Text: "cannot read the local public keys: " + err.Error()}}
	}
	var names []string
	for _, t := range m.Tunnels() {
		names = append(names, t.Name)
	}
	conds := alerts.HAKeyConds(names, local, peer, nil)
	var out []Finding
	for _, name := range names {
		if _, ok := local[name]; !ok {
			continue // reported by checkKeys
		}
		mine := condsFor(conds, name)
		if len(mine) == 0 {
			out = append(out, Finding{Check: "ha.keys " + name, Level: OK, Text: "same public key as the peer"})
		}
		for _, c := range mine {
			out = append(out, Finding{Check: "ha.keys " + name, Level: levelOf(c), Alert: c.ID,
				Text: c.Reason + ". Fix by hand: decide which key is right, then copy the tunnel's key directory to the other node (docs/install/HA-SETUP.md)"})
		}
	}
	if len(out) == 0 {
		out = append(out, Finding{Check: "ha.keys", Level: OK, Text: "no tunnel keys to compare"})
	}
	return out
}

// checkPeerZones compares the shared zone keys (dhcp, domain, dns, to_local, to_wan, ipv6.ra) with the HA peer's (Q-HA-11, AL-HA-14). A difference is a
// defect: Kea HA needs equal subnets and pools and the DNS names depend on the same keys. the sync push (POST /v1/sync/push, the WebUI) makes them equal.
func checkPeerZones(env Env) []Finding {
	if env.PeerZones == nil {
		return []Finding{{Check: "ha.zones", Level: Warn, Text: "the shared zone keys were not compared with the peer (no peer client)"}}
	}
	peer, err := env.PeerZones()
	if err != nil {
		return []Finding{{Check: "ha.zones", Level: Warn, Text: "cannot compare the zone keys with the peer: " + err.Error()}}
	}
	b, err := config.ReadFile(env.ConfigPath)
	if err != nil {
		return []Finding{{Check: "ha.zones", Level: Warn, Text: "cannot read the local config: " + err.Error()}}
	}
	local, err := api.ZonesOf(b)
	if err != nil {
		return []Finding{{Check: "ha.zones", Level: Warn, Text: "cannot read the local zones: " + err.Error()}}
	}
	diffs := api.CompareZoneSets(local, peer)
	if len(diffs) > 0 && api.SyncBlockOf(b).Blocks("zones") { // R-HA-57: blocked here (the peer's own doctor reports its block)
		return []Finding{{Check: "ha.zones", Level: OK, Text: "intended: the shared zone keys differ from the peer's; sync.block holds zones on this node"}}
	}
	if len(diffs) == 0 {
		return []Finding{{Check: "ha.zones", Level: OK, Text: "the shared zone keys equal the peer's"}}
	}
	var out []Finding
	for _, d := range diffs {
		out = append(out, Finding{Check: "ha.zones " + d.Zone, Level: Defect, Alert: "AL-HA-14", Text: d.String() + ". Make them equal: push the sync from the node that is right (normally the primary: `dmzctl ha sync push` there)"})
	}
	return out
}

// checkPeerPair is R-SW-40 for a running pair (`dmzctl bootstrap --join` already refuses it at pairing): two nodes with one machine-id (a cloned image) have the same stable-privacy
// link-local address and fail DAD; in the link-local mode the two HA interfaces must have one name (Kea's zoned peer URL). Only a salted hash of the id is compared.
func checkPeerPair(env Env, m *model.Model) []Finding {
	if env.PeerFacts == nil {
		return nil
	}
	peer, err := env.PeerFacts()
	if err != nil {
		return []Finding{{Check: "ha.pair", Level: Warn, Text: "cannot compare the machine-id and the HA interface name with the peer: " + err.Error()}}
	}
	raw, _ := os.ReadFile(paths.RP(env.Root, "/etc/machine-id"))
	local := pairing.PairFacts{MachineIDHash: pairing.MachineIDHash(string(raw), pairing.Salt(m.Ha.Vrid)), HAInterfaceName: m.Ha.Link.Name}
	fs := pairing.CheckPair(local, peer, m.Ha.LinkLocal())
	if len(fs) == 0 {
		return []Finding{{Check: "ha.pair", Level: OK, Text: "the two nodes have different machine-ids" + func() string {
			if m.Ha.LinkLocal() {
				return " and the same HA interface name"
			}
			return ""
		}()}}
	}
	var out []Finding
	for _, f := range fs {
		out = append(out, Finding{Check: "ha.pair " + f.Code, Level: Defect, Text: f.Message})
	}
	return out
}

// checkPeerClock is the doctor's own reading of the HA peer's clock (R-HA-34), independent of the guard's smoothed one: one request, the peer's answer
// stamped with its clock to the microsecond, the offset taken against the midpoint of the request. It serves a VIP pair, where no guard runs yet
// (R-HA-33), and confirms the guard's alarm in a shared-WAN pair. One reading has no smoothing: it errors at drift.RaiseAt like the guard does.
func checkPeerClock(env Env) []Finding {
	if env.PeerClock == nil {
		return nil
	}
	off, rtt, err := env.PeerClock()
	if err != nil {
		return []Finding{{Check: "ha.clock.peer", Level: Warn, Text: "cannot read the peer's clock: " + err.Error()}}
	}
	dir := "ahead of"
	if off < 0 {
		dir = "behind"
	}
	abs := math.Abs(off)
	if abs >= drift.RaiseAt {
		return []Finding{{Check: "ha.clock.peer", Level: Defect, Alert: "AL-HA-31",
			Text: fmt.Sprintf("the HA peer's clock is %.1f s %s this node's (round trip %.0f ms); an error from %.0f s: the pair's clocks must agree and frames are refused beyond 10 s. Check chrony on both nodes (`chronyc tracking`)", abs, dir, rtt*1000, drift.RaiseAt)}}
	}
	return []Finding{{Check: "ha.clock.peer", Level: OK, Text: fmt.Sprintf("the HA peer's clock is within %.3f s of this node's (round trip %.0f ms)", abs, rtt*1000)}}
}

// PeerClockFrom reads the peer's clock over GET /v1/ha/pair-facts: the offset is the peer's stamp minus the midpoint of the request.
func PeerClockFrom(root, configPath string) func() (float64, float64, error) {
	return func() (float64, float64, error) {
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return 0, 0, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var f api.PairFactsJSON
		t1 := float64(time.Now().UnixNano()) / 1e9
		if err := peer.Do(ctx, "GET", "/v1/ha/pair-facts", nil, &f); err != nil {
			return 0, 0, err
		}
		t2 := float64(time.Now().UnixNano()) / 1e9
		if f.Time == 0 {
			return 0, 0, errors.New("the peer does not report its time: it runs a release from before R-HA-34")
		}
		return f.Time - (t1+t2)/2, t2 - t1, nil
	}
}

// PeerFactsFrom asks the HA peer for its pair facts (GET /v1/ha/pair-facts, read scope).
func PeerFactsFrom(root, configPath string) func() (pairing.PairFacts, error) {
	return func() (pairing.PairFacts, error) {
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return pairing.PairFacts{}, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var f api.PairFactsJSON
		if err := peer.Do(ctx, "GET", "/v1/ha/pair-facts", nil, &f); err != nil {
			return pairing.PairFacts{}, err
		}
		return pairing.PairFacts{MachineIDHash: f.MachineIDHash, HAInterfaceName: f.HAInterfaceName}, nil
	}
}

// checkPeerDrift is the configuration drift alarm (Q-HA-12): every shared section (firewall, vpn, dns, monitor, performance) is compared with the HA peer's, and the last sync
// results are read. A difference is AL-HA-15 (defect); a failed sync is AL-HA-16 (defect) with the clear message it was recorded with. While the operator has sync switched off the
// difference is intended: it is shown, never raised.
func checkPeerDrift(env Env) []Finding {
	if env.PeerShared == nil {
		return nil
	}
	hold, _ := api.ReadSyncHold(env.Root)
	var out []Finding
	if hold.Off {
		out = append(out, Finding{Check: "ha.sync", Level: OK, Text: "intended: " + hold.Message()})
	}
	peer, err := env.PeerShared()
	if err != nil {
		out = append(out, Finding{Check: "ha.drift", Level: Warn, Text: "cannot compare the shared sections with the peer: " + err.Error()})
	} else if werr := pairing.CheckWindow(pairing.ProtocolVersion, peer.PairProtocol); werr != nil && !hold.Off {
		// R-HA-31: outside the N/N-1 window nothing is synced and nothing is compared (AL-HA-16)
		out = append(out, Finding{Check: "ha.version", Level: Defect, Alert: "AL-HA-16", Text: werr.Error()})
	} else if serr := api.CheckSchema(schemaOfConfig(env.ConfigPath), peer.SchemaVersion); serr != nil && !hold.Off {
		// R-CFG-68, Q-CFG-19: two layouts of the files: the sync is paused (AL-HA-16) and the sections are compared again once both are migrated
		out = append(out, Finding{Check: "ha.schema", Level: Warn, Alert: "AL-HA-16", Text: serr.Error()})
	} else if pairing.VersionsDiffer(version.Version, pairing.ProtocolVersion, peer.DmzdVersion, peer.PairProtocol) {
		// R-HA-31, Q-HA-19: a rolling upgrade is in progress; the plan hash carries the version, so a difference is expected and AL-HA-15 is held back
		out = append(out, Finding{Check: "ha.drift", Level: OK, Text: "held back: the nodes run different versions (this node " + version.Version + ", the peer " + func() string {
			if peer.DmzdVersion == "" {
				return "older than the pair protocol"
			}
			return peer.DmzdVersion
		}() + "), an upgrade is in progress; the shared sections are compared again when both run the same version"})
	} else if b, rerr := config.ReadFile(env.ConfigPath); rerr != nil {
		out = append(out, Finding{Check: "ha.drift", Level: Warn, Text: "cannot read the local config: " + rerr.Error()})
	} else if sec, serr := api.SharedSectionsOf(b); serr != nil {
		out = append(out, Finding{Check: "ha.drift", Level: Warn, Text: "cannot read the local shared sections: " + serr.Error()})
	} else {
		mine, theirs := api.SectionDigests(sec), api.SectionDigests(peer.Sections)
		here, there := api.SyncBlockOf(b), api.SyncBlock{Block: peer.Blocked, Reason: peer.BlockReason}
		diff := 0
		for _, name := range api.CommonSections(peer.Known) { // report-131: a section the peer's build does not know is not compared
			if mine[name] == theirs[name] {
				continue
			}
			diff++
			if w := blockedOn(here, there, name); w != "" { // R-HA-57: a blocked section's difference is intended
				out = append(out, Finding{Check: "ha.drift " + name, Level: OK, Text: "intended: the shared section " + name + " differs from the peer's; sync.block holds it on " + w})
				continue
			}
			if hold.Off {
				out = append(out, Finding{Check: "ha.drift " + name, Level: OK, Text: "intended: the shared section " + name + " differs from the peer's while sync is off"})
				continue
			}
			out = append(out, Finding{Check: "ha.drift " + name, Level: Defect, Alert: "AL-HA-15",
				Text: "the shared section " + name + " differs from the peer's. Push the sync from the node that is right; if this is a stepped migration or an A/B test, switch sync off first (`dmzctl ha sync off --reason ...`)"})
		}
		if diff == 0 {
			out = append(out, Finding{Check: "ha.drift", Level: OK, Text: "the shared sections equal the peer's"})
		}
	}
	if !hold.Off {
		res, _ := api.ReadSyncResults(env.Root)
		for _, kind := range []string{"push", "keys"} {
			r, ok := res[kind]
			if !ok || r.OK {
				continue
			}
			if kind == "keys" { // Q-HA-45: the doctor judges the present; a failed key pull is a defect only while a configured tunnel has no key here
				if m, err := status.LoadModel(env.ConfigPath); err == nil {
					if miss := api.MissingTunnelKeys(env.Root, m); len(miss) == 0 {
						out = append(out, Finding{Check: "ha.sync keys", Level: Warn, Text: "the last key pull failed at " + r.At.UTC().Format("2006-01-02 15:04:05 UTC") +
							" (" + r.Error + "); every tunnel has its key on this node, so nothing is missing. The backup retries the pull until one succeeds."})
						continue
					} else {
						out = append(out, Finding{Check: "ha.sync keys", Level: Defect, Alert: "AL-HA-16", Text: r.Error + " Missing here: " + strings.Join(miss, ", ") + "."})
						continue
					}
				}
			}
			out = append(out, Finding{Check: "ha.sync " + kind, Level: Defect, Alert: "AL-HA-16", Text: r.Error})
		}
	}
	return out
}

// NamesReconcileNow asks the lease-names daemon to read Kea's leases now (reason "doctor"); a daemon that is not running is fine (no names registered on this node).
func NamesReconcileNow(root string) error {
	_, err := dnsnames.Call(paths.RP(root, paths.DNSNamesSocket), dnsnames.Request{Cmd: "reconcile", Reason: "doctor"}, 10*time.Second)
	return err
}

// PeerSharedFrom asks the HA peer for its shared sections (GET /v1/sync/shared).
func PeerSharedFrom(root, configPath string) func() (api.Shared, error) {
	return func() (api.Shared, error) {
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return api.Shared{}, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var sh api.Shared
		err = peer.Do(ctx, "GET", "/v1/sync/shared", nil, &sh)
		return sh, err
	}
}

// PeerZonesFrom asks the HA peer for its shared zone keys (GET /v1/sync/shared).
func PeerZonesFrom(root, configPath string) func() (api.ZoneSet, error) {
	return func() (api.ZoneSet, error) {
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var sh api.Shared
		if err := peer.Do(ctx, "GET", "/v1/sync/shared", nil, &sh); err != nil {
			return nil, err
		}
		return sh.Zones, nil
	}
}

// checkMode is ok when the file exists with exactly mode want; a missing file or a wrong mode is a defect.
func checkMode(check, path string, want os.FileMode) Finding {
	fi, err := os.Stat(path)
	if err != nil {
		return Finding{Check: check, Level: Defect, Text: "missing: " + path}
	}
	if got := fi.Mode().Perm(); got != want {
		return Finding{Check: check, Level: Defect, Text: fmt.Sprintf("%s has mode %04o, want %04o", path, got, want)}
	}
	return Finding{Check: check, Level: OK, Text: fmt.Sprintf("%s mode %04o", path, want)}
}

func plural(word string, n int) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

func reason(r string) string {
	if r == "" {
		return ""
	}
	return " (" + r + ")"
}

// PeerKeysFrom asks the HA peer for its tunnel public-key digests (GET /v1/keys/public, scope read).
func PeerKeysFrom(root, configPath string) func() (map[string]string, error) {
	return func() (map[string]string, error) {
		peer, err := api.PeerFromConfig(root, configPath)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var out struct {
			Tunnels map[string]string `json:"tunnels"`
		}
		if err := peer.Do(ctx, "GET", "/v1/keys/public", nil, &out); err != nil {
			return nil, err
		}
		return out.Tunnels, nil
	}
}

func init() {
	api.DoctorReport = func(root, configPath string) any {
		fs := Diagnose(Env{Root: root, ConfigPath: configPath, PeerKeys: PeerKeysFrom(root, configPath), NamesReconcile: func() error { return NamesReconcileNow(root) }, PeerShared: PeerSharedFrom(root, configPath), PeerZones: PeerZonesFrom(root, configPath), PeerFacts: PeerFactsFrom(root, configPath), PeerClock: PeerClockFrom(root, configPath), LLDP: ExecLLDP, PeerLLDP: PeerLLDPFrom(root, configPath), InputChain: ExecInputChain, Replication: ReplicationFrom(root, configPath), DHCPVIPSenders: ExecDHCPVIPSenders, NatLeaks: ExecNatLeaks})
		return map[string]any{"version": version.Version, "exit": exitCode(fs), "findings": fs}
	}
}

// Run is `dmzctl doctor`.
func Run(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	findings := Diagnose(Env{Root: c.Root(), ConfigPath: path, PeerKeys: PeerKeysFrom(c.Root(), path), NamesReconcile: func() error { return NamesReconcileNow(c.Root()) }, PeerShared: PeerSharedFrom(c.Root(), path), PeerZones: PeerZonesFrom(c.Root(), path), PeerFacts: PeerFactsFrom(c.Root(), path), PeerClock: PeerClockFrom(c.Root(), path), LLDP: ExecLLDP, PeerLLDP: PeerLLDPFrom(c.Root(), path), Replication: ReplicationFrom(c.Root(), path),
		MTU: &MTUEnv{Run: c.Runner, Probe: !a.Bool("no_probe"), Internet: !a.Bool("no_probe")}, Chronyc: ExecChronyc, InputChain: ExecInputChain, DHCPVIPSenders: ExecDHCPVIPSenders, NatLeaks: ExecNatLeaks,
		ResolvedActive: func() bool {
			return strings.TrimSpace(c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"systemctl", "is-active", "systemd-resolved.service"}}).Stdout) == "active"
		},
		DaemonActive: func() bool {
			return strings.TrimSpace(c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"systemctl", "is-active", "dmzd.service"}}).Stdout) == "active"
		},
		Boot: func() *boothealth.Report {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if boothealth.Starting(ctx, c.Runner) {
				return nil
			}
			return boothealth.Scan(ctx, c.Runner, api.BootTime())
		},
		WANLease: func(m *model.Model) (alerts.WANLease, bool) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return addrwatch.Lease(ctx, c.Runner, c.Root(), m)
		},
		Uplink: func(m *model.Model) ([]alerts.UplinkTarget, bool) {
			if a.Bool("no_probe") {
				return nil, false
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return addrwatch.Monitor(ctx, c.Runner, c.Root(), m)
		},
		Duplicates: func(m *model.Model) ([]alerts.Duplicate, bool) {
			if a.Bool("no_probe") {
				return nil, false
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			return addrwatch.Duplicates(ctx, c.Runner, m), true
		}})
	code := exitCode(findings)
	if a.Bool("json") {
		b, _ := json.MarshalIndent(map[string]any{"version": version.Version, "exit": code, "findings": findings}, "", "  ")
		c.Printf("%s\n", b)
		return code
	}
	c.Printf("%s", Text(findings, c.Color(a))) // R-DOC-11: --json above is never coloured
	return code
}

// Text is the human report: the version line, one line per finding and the counts. With paint the level label and the non-zero counts are coloured
// (R-DOC-11); a label is padded by its plain width, so the text without the escape codes is the uncoloured report byte for byte.
func Text(findings []Finding, paint bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "dmzctl doctor %s\n", version.Version)
	nOK, nWarn, nDef := 0, 0, 0
	for _, f := range findings {
		label, tone := levelLabel(f.Level)
		pad := ""
		if label != "" {
			pad = strings.Repeat(" ", len("DEFECT ")-len(label))
		}
		id := ""
		if f.Alert != "" {
			id = " [" + f.Alert + "]"
		}
		fmt.Fprintf(&b, "  %s%s %-18s%s %s\n", cli.Paint(paint, tone, label), pad, f.Check, id, f.Text)
		switch f.Level {
		case OK:
			nOK++
		case Warn:
			nWarn++
		case Defect:
			nDef++
		}
	}
	count := func(n int, tone cli.Tone, s string) string { return cli.Paint(paint && n > 0, tone, s) }
	fmt.Fprintf(&b, "\n%s, %s, %s\n", count(nOK, cli.Good, fmt.Sprintf("%d ok", nOK)), count(nWarn, cli.Caution, fmt.Sprintf("%d %s", nWarn, plural("warning", nWarn))),
		count(nDef, cli.Bad, fmt.Sprintf("%d %s", nDef, plural("defect", nDef))))
	return b.String()
}

// levelLabel is a level's label and its tone (R-DOC-11): ok green, warn yellow, DEFECT red. An unknown level has no label, as before.
func levelLabel(l Level) (string, cli.Tone) {
	switch l {
	case OK:
		return "ok", cli.Good
	case Warn:
		return "warn", cli.Caution
	case Defect:
		return "DEFECT", cli.Bad
	}
	return "", cli.Good
}

func exitCode(fs []Finding) int {
	code := 0
	for _, f := range fs {
		switch f.Level {
		case Defect:
			return 2
		case Warn:
			code = 1
		}
	}
	return code
}

// checkLLDPWan is AL-LINK-1 as a doctor line (R-LINK-14, Q-LINK-2 amendment): a warning for as long as the WAN sends LLDP.
func checkLLDPWan(m *model.Model) []Finding {
	var out []Finding
	for _, c := range alerts.LLDPWanConds(m.Wan.Name, m.WanLLDPAdvertise()) {
		out = append(out, Finding{Check: "lldp.wan", Level: Warn, Alert: c.ID, Text: c.Reason})
	}
	return out
}

// blockedOn names the node whose sync.block holds the category (R-HA-57): "this node", "the peer", "both nodes", or "".
func blockedOn(here, peer api.SyncBlock, cat string) string {
	switch h, p := here.Blocks(cat), peer.Blocks(cat); {
	case h && p:
		return "both nodes"
	case h:
		return "this node"
	case p:
		return "the peer"
	}
	return ""
}
