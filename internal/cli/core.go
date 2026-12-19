// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// ApplyOpts are the flags of `dmzctl apply` (R-CLI-16).
type ApplyOpts struct {
	// Keep asks "Keep this change?" at a terminal after an apply through the daemon (R-CLI-91): yes confirms, no rolls back at once.
	Keep          bool
	Check         bool
	Tags          []string
	RecordPartial bool // with Tags: record the apply anyway, for a caller whose edit touched only the selected components (vpn key)
	ForceNetwork  bool
	// Vars are the role switches of R-APPLY-2 as `dmz_...=value` (the formula passed them with `ansible-playbook -e`): from `-e/--extra-vars`
	// and from $DMZ_APPLY_VARS (comma separated). A harness that must keep /etc/resolv.conf alone sets DMZ_APPLY_VARS=dmz_manage_resolv_conf=false.
	Vars []string
	// ConfirmNow confirms at once an apply that went through the daemon; WindowMinutes is its rollback window (0: the daemon's default). Neither means anything in-process.
	ConfirmNow    bool
	WindowMinutes int
	// Daemon lets the apply go through the daemon when it runs (only `apply` and `edit` set it, Q-APPLY-10; `host` and `vpn key` stay in-process).
	Daemon bool
	// NoPoint: the caller took its own restore point (takeover, restore), so the apply takes none (R-CLI-55). Unconfirmed: the change is not
	// confirmed by this apply (a takeover waits for its own confirm), so no last-good point is taken after it.
	NoPoint, Unconfirmed bool
	// NodeWritable lets ApplyDocument change node.yml when the split layout is in force (R-CFG-60: ha add, restore); an apply otherwise never writes it.
	NodeWritable bool
}

// applyVars sets the switches named by `dmz_...=value` entries on the engine options.
func applyVars(opt *apply.Options, vars []string) error {
	for _, v := range vars {
		name, val, ok := strings.Cut(strings.TrimSpace(v), "=")
		if !ok || name == "" {
			return Errorf("bad variable %q (use dmz_manage_resolv_conf=false)", v)
		}
		var b bool
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true", "yes", "1", "on":
			b = true
		case "false", "no", "0", "off":
		default:
			return Errorf("%s: %q is not true or false", name, val)
		}
		switch strings.TrimSpace(name) {
		case "dmz_manage_services":
			opt.ManageServices = b
		case "dmz_manage_packages":
			opt.ManagePackages = b
		case "dmz_rename_links":
			opt.RenameLinks = b
		case "dmz_manage_resolv_conf":
			opt.ManageResolvConf = b
		case "dmz_validate":
			opt.Validate = b
		case "dmz_set_owner":
			opt.SetOwner = b
		case "dmz_force_network":
			opt.ForceNetwork = b
		default:
			return Errorf("unknown variable %q (known: dmz_manage_services, dmz_manage_packages, dmz_rename_links, dmz_manage_resolv_conf, dmz_validate, dmz_set_owner, dmz_force_network)", name)
		}
	}
	return nil
}

// ApplyConfig validates the config at path, renders it and applies it with the engine (R-CLI-16; the formula ran the Ansible role). It returns
// the exit status; failures print `dmzctl: <message>` on stderr.
func ApplyConfig(c *Ctx, path string, o ApplyOpts) int {
	if !o.Check { // R-CLI-57: a Terraform-managed box is changed with Terraform; --check only reads
		if err := managed.Refuse(c.Root(), "apply"); err != nil {
			return c.Fail(err)
		}
	}
	b, warns, err := config.ReadFileWarn(path) // R-CFG-59
	var legacy *config.LegacyAfterSplitError
	if errors.As(err, &legacy) { // Q-CFG-13: the message says it all; "run dmz-setup" would be wrong
		return c.Fail(err)
	}
	if err != nil {
		return c.Failf("cannot read %s: %s (run dmz-setup first)", path, strerrorOf(err))
	}
	for _, w := range warns { // R-CFG-62: dhcp in both files, dmzd.yml's is used
		fmt.Fprintf(c.Stderr, "%s: warning: %s\n", c.Prog, w)
	}
	doc, err := config.Parse(b)
	if err != nil {
		return c.Failf("%s: invalid YAML: %v", path, err)
	}
	if o.Daemon {
		d, derr := viaDaemon(c, path, o)
		if derr != nil {
			return c.Fail(derr)
		}
		if d != nil {
			// the daemon validates and renders itself; the document goes as it is, and is saved on the confirm when it came from an edit
			return ApplyThroughDaemon(c, d, string(b), false, o)
		}
	}
	// R-APPLY-4: read, validate and render first; nothing is written before
	m, err := model.Resolve(doc)
	if err != nil {
		var ce *model.ConfigError
		if asConfigError(err, &ce) {
			fmt.Fprintf(c.Stderr, "%s: %s is invalid:\n", c.Prog, path)
			for _, e := range ce.Errors {
				fmt.Fprintf(c.Stderr, "  - %s\n", e)
			}
			return 1
		}
		return c.Fail(err)
	}
	hooverlay.Attach(m, c.RP)
	distro.Attach(m, c.RP)
	p := render.Render(m)
	opt := apply.DefaultOptions()
	opt.Check, opt.Tags, opt.ForceNetwork = o.Check, o.Tags, o.ForceNetwork
	opt.SSHConnection = c.Env("SSH_CONNECTION")
	opt.OSFamily = osFamily(c)
	if root := c.Root(); root != "" { // a scratch root: files only (R-APPLY-2)
		opt.Root, opt.ManageServices, opt.ManagePackages, opt.SetOwner, opt.ManageResolvConf = root, false, false, false, false
	}
	vars := o.Vars
	if env := c.Env("DMZ_APPLY_VARS"); env != "" {
		vars = append(strings.Split(env, ","), vars...)
	}
	if err := applyVars(&opt, vars); err != nil {
		return c.Fail(err)
	}
	if !o.Check { // R-APPLY-56: an in-process apply never runs under an apply that waits for its confirm, whose rollback would overwrite it
		if id, ended, ok := pendingApply(c); ok {
			if ended { // report-90: the window is over; the rollback is running (or needs the daemon), a confirm is no longer what is awaited
				return c.Failf("the confirm window of apply %s has ended: dmzd is rolling it back, which can take a minute (it logs \"rolled back\" when done: journalctl -u dmzd); apply again then. A box whose daemon stopped needs `systemctl start dmzd` to roll it back", id)
			}
			return c.Failf("an apply is waiting for its confirm (%s); confirm it (dmzctl confirm), or wait for the rollback; the rollback runs only while dmzd runs, so a box whose daemon stopped needs `systemctl start dmzd` to roll it back", id)
		}
	}
	if !o.Check && !o.NoPoint { // R-CLI-55: the point before an in-process apply; a failure to take it never fails the apply
		restorepoint.Safe(c.Root(), "apply", c.Now(), c.Stderr, restorepoint.Options{})
	}
	x := apply.ExtrasFromModel(m)
	x.Secrets = secretfiles.Needed(doc) // R-APPLY-63
	eng := apply.New(opt, apply.OSFS{Root: opt.Root, NoChown: !opt.SetOwner}, c.Runner, apply.Input{Plan: p, Extras: x}, c.Stderr)
	rep, err := eng.Apply(c.Ctx)
	for _, ch := range rep.Changes {
		fmt.Fprintln(c.Stdout, ch)
	}
	for _, nf := range rep.NonFatal { // R-NET-13, R-APPLY-63: reported, never fatal
		fmt.Fprintln(c.Stderr, nf)
	}
	if o.Check {
		for _, f := range rep.Files {
			if f.Diff != "" {
				fmt.Fprint(c.Stdout, f.Diff)
			}
		}
	}
	failed := 0
	if err != nil {
		failed = 1
	}
	if o.Check && m.WanLLDPAdvertise() { // R-LINK-14: the plan carries the warning too
		fmt.Fprintln(c.Stdout, "warning: "+lldpWanWarning(m.Wan.Name))
	}
	if o.Check { // Q-CFG-4: the sysctl findings and one line per dangerous key
		for _, l := range sysctl.Lines(m.SysctlWarnings, m.SysctlAlerts) {
			fmt.Fprintln(c.Stdout, l)
		}
		for _, l := range sysctl.PlanLines(sysctl.ActiveDangerous(m.Sysctl, m.SysctlAlerts)) {
			fmt.Fprintln(c.Stdout, l)
		}
	}
	// COMPATIBILITY SHIM (A-7): the Ansible-style recap line is kept because the rig suites parse it; no new command prints it.
	// An Ansible-style recap line: the rig suites read `changed=<n>` to check that a second apply changes nothing (R-APPLY-47).
	fmt.Fprintf(c.Stdout, "localhost                  : ok=%d    changed=%d    unreachable=0    failed=%d    skipped=0    rescued=0    ignored=0\n",
		len(rep.Changes)+1, len(rep.Changes), failed)
	if err != nil {
		return c.Fail(err)
	}
	if !o.Check && len(o.Tags) > 0 && !o.RecordPartial { // R-APPLY-46: a selection applies part of the document; the record would hide the rest
		fmt.Fprintf(c.Stderr, "note: --tags %s applied part of the configuration: it is not recorded as the applied configuration or a last-good point; a full `dmzctl apply` records it\n", strings.Join(o.Tags, ","))
		return 0
	}
	if !o.Check { // R-CLI-61: an in-process apply has no confirm step, so it is recorded as confirmed; a failure to record never fails the apply
		_ = applied.Write(path, c.RP(applied.File), c.Now())
		if !o.Unconfirmed { // R-CLI-55: a confirmed state is the last good
			restorepoint.Safe(c.Root(), restorepoint.ReasonConfirm, c.Now(), c.Stderr, restorepoint.Options{})
		}
	}
	return 0
}

// pendingApply reports the daemon's pending apply (R-APPLY-56): the record is read from the state directory; a record that does not parse still counts
// as pending (the daemon refuses applies then too, R-APPLY-55), with the id "unreadable".
func pendingApply(c *Ctx) (id string, ended, ok bool) {
	b, err := os.ReadFile(c.RP(apply.StateDir + "/pending.json"))
	if err != nil {
		return "", false, false
	}
	var p struct {
		ID       string    `json:"id"`
		Deadline time.Time `json:"deadline"`
	}
	if json.Unmarshal(b, &p) != nil || p.ID == "" {
		return "unreadable", false, true
	}
	return p.ID, !p.Deadline.IsZero() && !c.Now().Before(p.Deadline), true
}

func asConfigError(err error, target **model.ConfigError) bool {
	ce, ok := err.(*model.ConfigError)
	if ok {
		*target = ce
	}
	return ok
}

// osFamily reads /etc/os-release: the OSFamily of the distribution table (internal/distro, R-APPLY-3), "other" for an unsupported host.
func osFamily(c *Ctx) string {
	if f := distro.FromRoot(c.RP); f != nil {
		return f.OSFamily
	}
	return "other"
}

// CoreCommands are validate and apply (13.4); setup is registered by its own package.
func CoreCommands() []*Spec {
	return []*Spec{
		{Name: "confirm", Root: RootYes, Help: "confirm the apply that waits for it (cancels the rollback timer)", Run: runConfirm},
		{Name: "converged", Root: RootYes, Help: "has the node settled: nothing waits, the plan is empty, HA is up (exit 0 yes, 1 no with reasons; never waits)", Run: runConverged},
		{Name: "validate", Root: RootConfig, Help: "validate the configuration", Args: []*Arg{{Name: "file", N: Optional, Help: "the config to validate (default: the configured one)"}},
			Flags: []*Flag{{Names: []string{"--peer"}, Dest: "peer", Kind: String, Help: "the HA peer's config: refuse when the shared zone keys differ (Q-HA-11)"}},
			Run:   runValidate},
		{Name: "apply", Root: RootYes, Help: "render and apply the config",
			Flags: []*Flag{
				{Names: []string{"--check"}, Dest: "check", Kind: Bool, Help: "show what would change; change nothing"},
				{Names: []string{"--tags"}, Dest: "tags", Kind: String, Help: "only these components: network,firewall,dhcp,dns,time,bird,vpn,ha,packages,tools (not recorded as the applied configuration)"},
				{Names: []string{"--force-network"}, Dest: "force-network", Kind: Bool, Help: "allow deleting the link the management session uses"},
				{Names: []string{"-e", "--extra-vars"}, Dest: "extra-vars", Kind: Append, Metavar: "VAR=VALUE", Help: "a role switch, e.g. dmz_manage_resolv_conf=false (also $DMZ_APPLY_VARS, comma separated)"},
				{Names: []string{"--confirm-now"}, Dest: "confirm-now", Kind: Bool, Help: "through the daemon: confirm at once instead of waiting for `dmzctl confirm` (for scripts)"},
				{Names: []string{"--window"}, Dest: "window", Kind: Int, Metavar: "MIN", Help: "through the daemon: the rollback window in minutes (1 to 60; default 5)"},
			},
			Run: func(c *Ctx, a *Args) int {
				o := ApplyOpts{Check: a.Bool("check"), ForceNetwork: a.Bool("force-network"), Vars: a.List("extra-vars"), Daemon: true,
					ConfirmNow: a.Bool("confirm-now") || c.Env("DMZ_CONFIRM_NOW") != "", WindowMinutes: a.Int("window")}
				if t := a.Str("tags"); t != "" {
					o.Tags = strings.Split(t, ",")
					for _, x := range o.Tags { // R-APPLY-46: an unknown tag would select nothing and say nothing
						if !knownTag(x) {
							return c.Failf("--tags: unknown tag %q (known: %s)", x, strings.Join(ApplyTags, ","))
						}
					}
				}
				path := c.ConfigPath(a)
				if !o.Check && a.Str("config") == "" && c.Env("DMZ_CONFIG") == "" && filepath.Base(path) == config.LegacyFile && AutoSplit != nil {
					// R-CFG-61: a box that still has only gateway.yml is split once, with a backup, by the first apply of a build that knows the two files
					if _, err := os.Stat(path); err == nil {
						if err := AutoSplit(c, filepath.Dir(path)); err != nil {
							fmt.Fprintf(c.Stderr, "note: %s was not split into node.yml and dmzd.yml (%v); applying it as it is\n", path, err)
						} else {
							path = c.ConfigPath(a)
						}
					}
				}
				return ApplyConfig(c, path, o)
			}},
	}
}

// AutoSplit is `dmzctl migrate split` for the first apply on a box with a one-file gateway.yml (R-CFG-61); the migrate package sets it (it imports this one).
var AutoSplit func(c *Ctx, dir string) error

// R-CLI-15, R-VAL-11: dmzctl validate, and the zone matrix with more than one zone
func runValidate(c *Ctx, a *Args) int {
	path := c.ConfigPath(a)
	if f := a.Str("file"); f != "" {
		path = f
	}
	return validateFile(c, path, a.Str("peer"))
}

// ValidateFile is `dmzctl validate FILE` for the commands that validate first (`change`, R-CLI-91).
func ValidateFile(c *Ctx, path string) int { return validateFile(c, path, "") }

// ErrText is an error in the words of dmzctl (a file error without the path).
func ErrText(err error) string { return strerrorOf(err) }

func validateFile(c *Ctx, path, peer string) int {
	b, err := config.ReadFile(path) // R-CFG-59
	if err != nil {
		return c.Failf("cannot read %s: %s", path, strerrorOf(err))
	}
	doc, err := config.Parse(b)
	if err != nil {
		return c.Failf("%s: invalid YAML: %v", path, err)
	}
	if doc == nil { // dmzctl turns an empty file into {} (R-VAL-2)
		doc = config.NewMap()
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		fmt.Fprintf(c.Stderr, "%s: %d problem(s):\n", path, len(errs))
		for _, e := range errs {
			fmt.Fprintf(c.Stderr, "  - %s\n", e)
		}
		for _, h := range validate.Hints(errs) { // R-VAL-452
			fmt.Fprintf(c.Stderr, "hint: %s\n", h)
		}
		return 1
	}
	if pf := peer; pf != "" { // Q-HA-11: a pair whose shared zone keys differ is refused
		pb, err := config.ReadFile(pf) // R-CFG-59: the peer's dmzd.yml with its node.yml, as for this node (report-160)
		if err != nil {
			return c.Failf("cannot read %s: %s", pf, strerrorOf(err))
		}
		diffs, err := api.CompareZones(b, pb)
		if err != nil {
			return c.Failf("%s: %v", pf, err)
		}
		if len(diffs) > 0 {
			fmt.Fprintf(c.Stderr, "%s and %s differ in keys that must be equal on an HA pair (Q-HA-11):\n", path, pf)
			for _, d := range diffs {
				fmt.Fprintf(c.Stderr, "  - %s\n", d)
			}
			return 1
		}
	}
	c.Printf("%s: OK\n", path)
	m, err := model.Resolve(doc)
	if err != nil {
		return c.Fail(err)
	}
	for _, l := range ZoneMatrix(m) {
		c.Println(l)
	}
	for _, l := range m.BGPReport() { // R-RTG-16, R-BGP-15: the effective sets, so nobody has to read BIRD
		c.Println(l)
	}
	for _, w := range Warnings(m) {
		c.Printf("warning: %s\n", w)
	}
	for _, l := range sysctl.Lines(m.SysctlWarnings, m.SysctlAlerts) { // Q-CFG-4: never blocks
		c.Println(l)
	}
	return 0
}

// ZoneMatrix is R-VAL-12: who may start connections to whom, with two or more LAN zones.
func ZoneMatrix(m *model.Model) []string {
	if len(m.Lans) < 2 {
		return nil
	}
	out := []string{fmt.Sprintf("zone matrix (who may start connections to whom; firewall.zones, default firewall.between_zones: %s):", m.Firewall.BetweenZones)}
	for _, a := range m.Lans {
		for _, b := range m.Lans {
			if a.Zone == b.Zone {
				continue
			}
			action, named := m.Firewall.BetweenZones, false
			for _, r := range m.Firewall.Zones {
				if r.Src == a.Zone && r.Dst == b.Zone {
					action, named = r.Action, true
				}
			}
			line := fmt.Sprintf("  %12s -> %-12s %s", a.Zone, b.Zone, action)
			if !named {
				line += "  (default)"
			}
			out = append(out, line)
		}
	}
	return out
}

// lldpWanWarning is the persistent warning for `wan.lldp.advertise: true` (R-LINK-14, AL-LINK-1).
func lldpWanWarning(wan string) string {
	return "wan.lldp.advertise: this box sends LLDP on the WAN " + wan + " and names itself to the upstream device (AL-LINK-1 warning alert); set it to false to stop"
}

// Warnings is R-VAL-13: the notes about a valid config, in order. They never change the exit status.
func Warnings(m *model.Model) []string {
	var out []string
	svc := func(l *model.Lan) []string {
		if l.ToLocal != nil {
			return l.ToLocal
		}
		return m.Firewall.LanToLocal
	}
	has := func(l []string, s string) bool {
		for _, x := range l {
			if x == s {
				return true
			}
		}
		return false
	}
	if len(m.Lans) >= 2 {
		for _, l := range m.Lans {
			named := false
			for _, r := range m.Firewall.Zones {
				if r.Src == l.Zone || r.Dst == l.Zone {
					named = true
				}
			}
			if !named {
				out = append(out, fmt.Sprintf("zone '%s' has no firewall.zones rule: it is %s to and from every other zone (firewall.between_zones)", l.Zone, m.Firewall.BetweenZones))
			}
		}
	}
	for _, l := range m.Lans {
		if l.Dhcp.Enabled && !has(svc(l), "dhcp") {
			out = append(out, fmt.Sprintf("zone '%s': dhcp is enabled but 'dhcp' is not in its to_local services, so Kea does not answer there", l.Zone))
		}
	}
	for _, l := range m.Lans {
		kea := l.Dhcp.Enabled && has(svc(l), "dhcp")
		if l.Dns.Enabled && !has(svc(l), "dns") && !m.RuleOpens(l, "udp", 53) { // R-FW-58: an expanded dns preset is a rule
			out = append(out, fmt.Sprintf("zone '%s': dns is enabled but 'dns' is not in its to_local services, so its clients cannot reach the resolver (they would be handed its address by DHCP)", l.Zone))
		}
		if l.Dns.RegisterLeases && !kea {
			out = append(out, fmt.Sprintf("zone '%s': register_leases is on but Kea does not answer there (dhcp disabled or not in to_local): no names to register", l.Zone))
		}
	}
	if m.WanLLDPAdvertise() { // R-LINK-14, Q-LINK-2 amendment: persistent, never silent (AL-LINK-1)
		out = append(out, lldpWanWarning(m.Wan.Name))
	}
	if has(m.Firewall.WanToLocal, "ssh") {
		out = append(out, "firewall.wan_to_local has ssh: reachable from the internet; new connections are rate limited per source, but nothing here hardens sshd (key-only login is yours to set)")
	}
	if m.Ha != nil {
		out = append(out, fmt.Sprintf("ha: the HA link %s must be a direct cable or a VLAN used by nothing else; the peer is trusted for vrrp, conntrackd, the Kea HA API and ssh only", m.Ha.Link.Name))
		if m.Ha.Shared != nil && m.Ha.Shared.UnderlayAddr != nil {
			out = append(out, fmt.Sprintf("ha.wan.underlay_address %s puts an address on the physical WAN NIC %s: that is a second identity (MAC and IP) towards the ISP, which breaks the one-MAC rule of a shared WAN port; use it in a lab or for management only", m.Ha.Shared.UnderlayAddr, m.Ha.Shared.Underlay))
		}
	}
	for _, l := range m.Lans { // R-DHCP-10, Q-DHCP-4: the relay's target is outside the document, so the config can only say it once
		if m.Ha != nil && l.Dhcp.Enabled && has(svc(l), "dhcp") && len(l.Dhcp.RelaySubnets) > 0 {
			out = append(out, fmt.Sprintf("zone '%s': dhcp relay_subnets on an HA pair: point each relay at both nodes' own addresses, never at the VIP (Kea's raw sockets never see a packet sent to the VIP, R-DHCP-10)", l.Zone))
		}
	}
	for _, t := range m.IPsecTunnels() { // R-IPSEC-12: a weak suite accepted on purpose; R-IPSEC-24: a peer given as a name cannot be pinned in the firewall
		s := t.IPsec
		for _, p := range append(append([]string{}, s.IKE...), s.ESP...) {
			if validate.IPsecWeakSuite(p) && s.WeakOverride == p {
				out = append(out, fmt.Sprintf("ipsec tunnel '%s': the weak suite %s is accepted by weak_override; use it only because the peer leaves no choice", t.Name, p))
			}
		}
		if !s.PeerAddr.IsValid() {
			out = append(out, fmt.Sprintf("ipsec tunnel '%s': the peer is a name, so IKE and ESP are accepted on the WAN from any source (strongSwan resolves it, the firewall cannot); an address pins them to the peer (R-IPSEC-10)", t.Name))
		}
	}
	if m.Routing != nil && m.Routing.BGP != nil { // R-RTG-16, Q-RTG-7: nothing narrows the guards
		for _, n := range m.Routing.BGP.Neighbors {
			if p := m.BGPPolicyOf(n); len(p.Narrowed) > 0 { // Q-RTG-8: a note, never an error
				out = append(out, fmt.Sprintf("neighbor %s: accept narrowed to the remote_networks allow set of zone %s: %s", n.Name, p.Zone, strings.Join(p.Narrowed, "; ")))
			}
			if m.BGPPolicyOf(n).WarnsAcceptsAny() {
				out = append(out, fmt.Sprintf("neighbor %s accepts any prefix the guards allow: give it accept: [...] or a remote_networks bound on its zone to say who may be believed", n.Name))
			}
		}
	}
	if w := privateTunnelWarning(m); w != "" { // R-V6-14
		out = append(out, w)
	}
	if w := disabledAdminWarning(m.Raw); w != "" { // R-VAL-454
		out = append(out, w)
	}
	return out
}

// disabledAdminWarning is R-VAL-454 (b): `admin.enabled: false` beside other admin keys, which the model drops (no overlay, no peer sync, no
// key sync). An absent or null enabled with other keys is the validator's error, never a warning.
func disabledAdminWarning(raw any) string {
	doc, ok := raw.(*config.Map)
	if !ok {
		return ""
	}
	av, _ := doc.Get("admin")
	a, ok := av.(*config.Map)
	if !ok {
		return ""
	}
	if e, _ := a.Get("enabled"); e != false {
		return ""
	}
	var keys []string
	for _, k := range a.Keys() {
		if k != "enabled" {
			keys = append(keys, "admin."+fmt.Sprint(k))
		}
	}
	if len(keys) == 0 {
		return ""
	}
	return "admin.enabled is false: " + strings.Join(keys, ", ") + " are not used (no overlay, no peer sync, no key sync)"
}

// privateTunnelWarning is R-V6-14 (Q-V6-3): a 6in4 tunnel whose local address (local_ipv4, else the static WAN address) is private or shared address
// space sits behind NAT: the broker must know the public address and the NAT must pass protocol 41.
func privateTunnelWarning(m *model.Model) string {
	if m.Wan == nil || m.Wan.IPv6 == nil || m.Wan.IPv6.Tunnel == nil {
		return ""
	}
	var loc netip.Addr
	switch {
	case m.Wan.IPv6.Tunnel.Local != nil:
		loc = *m.Wan.IPv6.Tunnel.Local
	case m.Wan.Addr != nil:
		loc = m.Wan.Addr.Addr
	default:
		return ""
	}
	if !loc.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(loc) {
		return ""
	}
	return "wan.ipv6.tunnel: the tunnel's local address " + loc.String() + " is private, so the box is behind NAT: the broker must be given the public address, and the NAT must pass protocol 41 to this box"
}

// ApplyTags are the valid --tags (R-APPLY-46).
var ApplyTags = []string{"network", "firewall", "dhcp", "dns", "time", "bird", "vpn", "ha", "logging", "packages", "tools"}

func knownTag(t string) bool {
	for _, k := range ApplyTags {
		if t == k {
			return true
		}
	}
	return false
}

// preinstallPackages is the client half of R-APPLY-64 (Q-FED-8): the packages the document needs are installed here, in the admin's session, before
// the daemon (which installs none) applies it. A document that does not validate is left to the daemon, which reports the errors; a scratch root,
// dmz_manage_packages=false and an unknown OS family install nothing (the daemon refuses the last itself, R-APPLY-3).
func preinstallPackages(c *Ctx, doc string, o ApplyOpts) error {
	if c.Root() != "" {
		return nil
	}
	opt := apply.DefaultOptions()
	opt.OSFamily = osFamily(c)
	vars := o.Vars
	if env := c.Env("DMZ_APPLY_VARS"); env != "" {
		vars = append(strings.Split(env, ","), vars...)
	}
	if err := applyVars(&opt, vars); err != nil {
		return err
	}
	if !opt.ManagePackages || distro.ByOSFamily(opt.OSFamily) == nil {
		return nil
	}
	v, err := config.Parse([]byte(doc))
	if err != nil {
		return nil
	}
	m, err := model.Resolve(v)
	if err != nil {
		return nil
	}
	hooverlay.Attach(m, c.RP)
	distro.Attach(m, c.RP)
	installed, err := apply.InstallPackages(c.Ctx, opt, c.Runner, render.Render(m), c.Stderr)
	if err != nil {
		return err
	}
	if len(installed) > 0 {
		c.Printf("installed packages: %s\n", strings.Join(installed, " "))
	}
	return nil
}
