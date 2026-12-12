// SPDX-License-Identifier: GPL-2.0-only

// Package bootstrap is `dmzctl bootstrap` (Q-CLI-12, Q-CLI-13): a base-installed Arch box, or both boxes of an HA pair, up to the first apply.
//
// Every step first looks at what is there and says ok (done), changed, would change (--dry-run) or refused; a second run changes nothing, a run that
// stopped half-way continues, and nothing is replaced without a backup. The state is files on disk (the config, the secrets, /var/lib/dmz/bootstrap).
package bootstrap

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	hactl "git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func init() { cli.Register(Spec()) }

// Step states.
const (
	stOK      = "ok"
	stChanged = "changed"
	stWould   = "would change"
	stRefused = "refused"
	stTodo    = "todo"
)

// Spec is the `bootstrap` command.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "bootstrap", Root: cli.RootYes, Help: "prepare this node, or both nodes of an HA pair, for the first apply (idempotent, backed up)",
		Desc: "dmzctl bootstrap: from a base-installed Arch box to a node dmzd can apply, step by step.\n\n" +
			"  preflight  config  validate  secrets  takeover  pairing\n\n" +
			"Every step says ok (already done), changed, would change (--dry-run) or refused. A second run changes nothing.\n\n" +
			"A new box that will be the second node of a pair: dmzctl bootstrap --for-pair, then on the primary dmzctl ha add (docs/install/HA-ADD.md).\n" +
			"(Older: an HA primary prints a pairing token; on the secondary: dmzctl bootstrap --join TOKEN. See docs/install/BOOTSTRAP.md.)\n",
		Flags: []*cli.Flag{
			{Names: []string{"--status"}, Dest: "status", Kind: cli.Bool, Help: "print the status of the last takeover (R-CLI-54) and stop"},
			{Names: []string{"--role"}, Dest: "role", Kind: cli.String, Metavar: "ROLE", Help: "standalone, primary or secondary: checked against the configuration, default what it says"},
			{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: cli.Bool, Help: "show the plan; write and run nothing"},
			{Names: []string{"--yes", "-y"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask before applying the plan"},
			{Names: []string{"--no-takeover"}, Dest: "no-takeover", Kind: cli.Bool, Help: "leave NetworkManager and the interfaces alone"},
			{Names: []string{"--window"}, Dest: "window", Kind: cli.String, Default: "10", Metavar: "MIN", Help: "minutes the takeover waits for `dmzctl host confirm` (1 to 60)"},
			{Names: []string{"--rename-links"}, Dest: "rename-links", Kind: cli.Bool, Help: "the takeover renames the NICs to the config's names now (R-CLI-52 F7; each link drops briefly: use the console)"},
			{Names: []string{"--keep"}, Dest: "keep", Kind: cli.Append, Metavar: "UNIT", Help: "the takeover does not stop this unit (repeatable); if it holds a port dmzd needs, the takeover refuses (R-CLI-68)"},
			{Names: []string{"--for-pair"}, Dest: "for-pair", Kind: cli.Bool, Help: "a new box that `dmzctl ha add` on the primary will make the second node: check and prepare it, configure nothing (R-CLI-115)"},
			{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "with --for-pair: move a dmzd configuration left on this box to /var/lib/dmz/backup"},
			{Names: []string{"--join"}, Dest: "join", Kind: cli.String, Metavar: "TOKEN", Help: "secondary: the pairing token the primary printed (older; pair with `dmzctl ha add` on the primary, Q-CLI-25)"},
			{Names: []string{"--rotate-ha-secret"}, Dest: "rotate", Kind: cli.Bool, Help: "replace the HA secret (and, on a secondary with --join, the one it has); the old file is backed up"},
			{Names: []string{"--replace-keys"}, Dest: "replace-keys", Kind: cli.Bool, Help: "with --join: replace tunnel keys that differ from the primary's; the old files are backed up"},
			{Names: []string{"--new-token"}, Dest: "new-token", Kind: cli.Bool, Help: "primary: issue a new pairing token even when one is valid or used"},
			{Names: []string{"--ttl"}, Dest: "ttl", Kind: cli.Int, Default: "30", Metavar: "MIN", Help: "minutes a new pairing token lives (1 to 1440)"},
			{Names: []string{"--primary"}, Dest: "primary", Kind: cli.String, Metavar: "ADDR", Help: "with --join: reach the primary at this address instead of the token's HA address (the host key stays pinned)"},
			{Names: []string{"--ssh-user"}, Dest: "ssh-user", Kind: cli.String, Metavar: "USER", Help: "with --join: your account on the primary (default: the account you ran sudo from); its key or password, and sudo there"},
			{Names: []string{"--ssh-identity"}, Dest: "ssh-identity", Kind: cli.String, Metavar: "FILE", Help: "with --join: ssh -i FILE"},
			{Names: []string{"--export-pairing"}, Dest: "export-pairing", Kind: cli.String, Metavar: "MODE", Help: "(run by --join over SSH on the primary) bundle, hashes or done"},
		},
		Subs: []*cli.Spec{{Name: "rollback", Help: "undo a takeover that waits for its confirm now, without waiting for the timer", Run: runRollback}},
		Run:  run,
	}
}

// runRollback is R-CLI-53: `dmzctl bootstrap rollback` is the rollback of a takeover that bootstrap started, now. What bootstrap made (the config, the
// secrets, the tokens) is kept, so a second `dmzctl bootstrap` resumes.
func runRollback(c *cli.Ctx, a *cli.Args) int {
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{host.Spec()}}, []string{"host", "rollback"})
	if rc == 0 {
		c.Println("The config and secrets bootstrap made are kept. Fix the cause, then run `dmzctl bootstrap` again.")
	}
	return rc
}

type result struct {
	state, detail string
	stop          bool   // do not run the later steps
	stopMsg       string // what to tell the operator
}

type step struct {
	name string
	fn   func(do bool) result
}

type boot struct {
	c    *cli.Ctx
	a    *cli.Args
	path string
	m    *model.Model
	role string // standalone, primary or secondary: what this run is for
	// forPair: --for-pair, a box that ha add will make the second node (R-CLI-115): its own steps and summary
	forPair bool
}

func run(c *cli.Ctx, a *cli.Args) int {
	if a.Bool("status") {
		return host.PrintStatus(c) // R-CLI-54
	}
	if mode := a.Str("export-pairing"); mode != "" {
		return runExport(c, a, mode)
	}
	if w := a.Str("window"); w != "" {
		if n := atoi(w); n < 1 || n > 60 {
			return c.Failf("--window must be 1 to 60 minutes")
		}
	}
	if n := a.Int("ttl"); n < 1 || n > 1440 {
		return c.Failf("--ttl must be 1 to 1440 minutes")
	}
	switch r := a.Str("role"); r {
	case "", "standalone", "primary", "secondary":
	default:
		return c.Failf("--role is standalone, primary or secondary, not %q", r)
	}
	if !a.Bool("dry-run") { // a dry run writes nothing, not even the lock file
		release, err := lock(c)
		if err != nil {
			return c.Fail(err)
		}
		defer release()
	}
	if a.Bool("for-pair") && (a.Str("join") != "" || a.Str("role") != "" || a.Bool("new-token")) {
		return c.Failf("--for-pair prepares a box for `dmzctl ha add`: it takes no --join, --role or --new-token")
	}
	if a.Bool("force") && !a.Bool("for-pair") {
		return c.Failf("--force goes with --for-pair")
	}
	b := &boot{c: c, a: a, path: c.ConfigPath(a), forPair: a.Bool("for-pair")}
	if a.Bool("dry-run") {
		return b.main()
	}
	done := openRunLog(c, a) // R-CLI-114
	rc := b.main()
	done(rc)
	return rc
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func (b *boot) steps() []step {
	if b.forPair {
		return b.forPairSteps()
	}
	return []step{
		{"preflight", b.preflight}, {"config", b.config}, {"validate", b.validate},
		{"secrets", b.secrets}, {"takeover", b.takeover}, {"pairing", b.pairing}, {"linkpair", b.linkpair},
	}
}

func (b *boot) show(name string, r result) {
	b.c.Printf("  %-13s %-10s %s\n", r.state, name, r.detail)
}

// R-CLI-103: dmzctl bootstrap (Q-CLI-12)
func (b *boot) main() int {
	c, a := b.c, b.a
	dry := a.Bool("dry-run")
	// 1. the plan: every step looks, none changes anything
	c.Println("plan")
	changes, todo := 0, 0
	for _, s := range b.steps() {
		r := s.fn(false)
		b.show(s.name, r)
		switch r.state {
		case stRefused:
			c.Println("\nnothing was changed.")
			b.summary() // a token issued earlier is still the way the secondary joins (report-114)
			return 1
		case stWould:
			changes++
		case stTodo:
			todo++
		}
		if r.stop {
			break
		}
	}
	if dry {
		c.Printf("\n--dry-run: %d step(s) would change something; nothing was written or run.\n", changes)
		return 0
	}
	if changes == 0 {
		c.Println("\nnothing to do.")
		b.summary()
		return 0
	}
	if !a.Bool("yes") && !b.confirm() {
		c.Println("\nnothing was changed.")
		return 1
	}
	// 2. the same steps, now changing
	c.Println("\napplying")
	for _, s := range b.steps() {
		r := s.fn(true)
		b.show(s.name, r)
		if r.state == stRefused {
			c.Println("\nstopped; what was done stays. Fix the cause and run the same command again: it continues where it stopped.")
			// report-114: the primary's linkpair refuses until the secondary has joined, and the secondary cannot join without the token: print it here too.
			b.summary()
			return 1
		}
		if r.stop {
			if r.stopMsg != "" {
				c.Printf("\n%s\n", r.stopMsg)
			}
			return 0
		}
	}
	b.summary()
	return 0
}

func (b *boot) confirm() bool {
	b.c.Printf("\nApply this plan? [y/N] ")
	line, _ := bufio.NewReader(b.c.Stdin).ReadString('\n')
	l := strings.ToLower(strings.TrimSpace(line))
	return l == "y" || l == "yes"
}

// ------------------------------------------------------------------ steps

func (b *boot) preflight(do bool) result {
	rows := host.Rows(b.c, b.path)
	var fix []string
	note := ""
	for _, r := range rows {
		if r.Level != "FIX" || r.What == "gateway.yml" || strings.HasPrefix(r.What, "secret ") { // an invalid config is the validate step's; the secrets are made by the secrets step (the takeover F1 checks them again, R-CLI-52)
			continue
		}
		if r.What == "NetworkManager" { // the takeover is what fixes it; with --no-takeover the operator chose to leave it, and the apply will say so
			if b.a.Bool("no-takeover") {
				note = " (NetworkManager is still in charge: the apply refuses until `dmzctl host takeover`)"
			}
			continue
		}
		if r.What == "systemd-networkd" && !b.a.Bool("no-takeover") { // Q-FED-4: not installed on Fedora; the takeover installs it
			continue
		}
		fix = append(fix, r.What+": "+r.Detail)
	}
	if len(fix) > 0 {
		return result{state: stRefused, detail: strings.Join(fix, "; ")}
	}
	return result{state: stOK, detail: fmt.Sprintf("%d checks, nothing in the way%s", len(rows), note)}
}

func (b *boot) config(do bool) result {
	_, err := os.Stat(b.path)
	switch {
	case err == nil:
		return result{state: stOK, detail: b.path + " exists (never overwritten)"}
	case !errors.Is(err, os.ErrNotExist):
		return result{state: stRefused, detail: err.Error()}
	}
	if !do {
		return result{state: stWould, detail: "write a draft " + b.path + " from the running network; later steps wait until you reviewed it", stop: true}
	}
	yml, notes, err := host.DraftYAML(b.c)
	if err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	if err := ensureDir(filepath.Dir(b.path), 0o755); err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	if b.a.Str("config") == "" && b.c.Env("DMZ_CONFIG") == "" && filepath.Base(b.path) == config.LegacyFile {
		// R-CLI-101: the draft is the two files of the split layout; the review is of both
		np, mp, werr := config.WritePair(filepath.Dir(b.path), []byte(yml), 0o640)
		if werr != nil {
			return result{state: stRefused, detail: werr.Error()}
		}
		for _, n := range notes {
			fmt.Fprintf(b.c.Stderr, "note: %s\n", n)
		}
		return result{state: stChanged, detail: "wrote the draft " + np + " and " + mp, stop: true,
			stopMsg: "Review " + np + " and " + mp + " (the WAN and the LAN), then run `dmzctl bootstrap` again. A pair is made later from this box with `dmzctl ha add`; a box that will be the second node of a pair needs no draft: `sudo dmzctl bootstrap --for-pair --force` moves it aside (R-CLI-115)."}
	}
	if err := atomicWrite(b.path, []byte(yml), 0o640); err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	for _, n := range notes {
		fmt.Fprintf(b.c.Stderr, "note: %s\n", n)
	}
	return result{state: stChanged, detail: "wrote the draft " + b.path, stop: true,
		stopMsg: "Review " + b.path + " (the WAN and the LAN), then run `dmzctl bootstrap` again. A pair is made later from this box with `dmzctl ha add`; a box that will be the second node of a pair needs no draft: `sudo dmzctl bootstrap --for-pair --force` moves it aside (R-CLI-115)."}
}

func (b *boot) validate(do bool) result {
	cfg, err := cli.LoadConfig(b.path)
	if err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			e := ce.Errors
			more := ""
			if len(e) > 3 {
				more, e = fmt.Sprintf(" (and %d more: dmzctl validate)", len(e)-3), e[:3]
			}
			return result{state: stRefused, detail: b.path + " is invalid: " + strings.Join(e, "; ") + more}
		}
		return result{state: stRefused, detail: err.Error()}
	}
	b.m = m
	cfgRole := "standalone"
	if m.Ha != nil {
		cfgRole = m.Ha.Role
	}
	want := b.a.Str("role")
	if want == "" {
		want = cfgRole
	}
	if want != cfgRole {
		return result{state: stRefused, detail: fmt.Sprintf("the configuration says this node is %s, --role says %s", cfgRole, want)}
	}
	if b.a.Str("join") != "" && cfgRole != "secondary" {
		return result{state: stRefused, detail: fmt.Sprintf("--join is for the secondary; the configuration says this node is %s", cfgRole)}
	}
	if b.a.Bool("rotate") && cfgRole == "standalone" {
		return result{state: stRefused, detail: "--rotate-ha-secret: this node has no HA"}
	}
	for _, g := range []struct {
		on   bool
		what string
	}{{b.a.Str("join") != "", "bootstrap --join"}, {b.a.Bool("rotate"), "bootstrap --rotate-ha-secret"}} { // R-HA-53
		if !g.on {
			continue
		}
		if err := sealflag.Refuse(b.c.RP(paths.HASealFile), g.what); err != nil {
			return result{state: stRefused, detail: err.Error()}
		}
	}
	if m.Ha != nil && m.Ha.Link.Addr != nil && m.Ha.Link.Addr.Addr == m.Ha.Peer {
		return result{state: stRefused, detail: "ha.peer is this node's own HA address"}
	}
	b.role = cfgRole
	return result{state: stOK, detail: "valid, role " + cfgRole}
}

func (b *boot) secrets(do bool) result {
	if b.m == nil {
		return result{state: stRefused, detail: "no valid config"}
	}
	switch b.role {
	case "standalone":
		return result{state: stOK, detail: "no HA: no HA secret; tunnel keys are made by the first apply"}
	case "primary":
		return b.primarySecrets(do)
	}
	return b.secondarySecrets(do)
}

type item struct {
	label, path string
	gen         func() (string, error)
	valid       func(string) error
	rotate      bool
}

func vrrpValid(s string) error {
	if n := len(s); n < 1 || n > 8 {
		return fmt.Errorf("it must be 1 to 8 characters (the VRRP PASS limit), it has %d", n)
	}
	return nil
}

func syncValid(s string) error {
	if len(s) < 32 {
		return fmt.Errorf("it must be at least 32 bytes, it has %d", len(s))
	}
	return nil
}

func (b *boot) primarySecrets(do bool) result {
	items := []item{{"HA secret", b.c.RP(b.m.Ha.SecretFile), func() (string, error) { return newSecret(8) }, vrrpValid, b.a.Bool("rotate")}}
	if b.m.Ha.SyncKeyFile != "" { // every schema 2 pair names the key (Q-HA-27), VIP or shared WAN
		items = append(items, item{"HA sync key", b.c.RP(b.m.Ha.SyncKeyFile), newSyncKey, syncValid, false})
	}
	if wl := b.m.Ha.WitnessLease; wl != nil { // the witness's own key (contract ha-lease 9.7): a common secret made on the primary beside the sync key
		items = append(items, item{"HA witness key", b.c.RP(wl.KeyFile), newSyncKey, syncValid, false})
	}
	state, parts := stOK, []string{}
	for _, it := range items {
		st, d := b.ensure(it, do)
		parts = append(parts, d)
		if st == stRefused {
			return result{state: stRefused, detail: d}
		}
		if st != stOK && state == stOK {
			state = st
		}
	}
	if b.a.Bool("rotate") && do {
		b.resetPairing()
	}
	// R-API-18 (Q-SEC-6): the pair CA, a common secret made on the primary with the other HA secrets and carried by the bundle
	switch {
	case pairca.Exists(b.c.Root()):
		parts = append(parts, "pair CA present in "+b.c.RP(pairca.CACertFile))
	case !do:
		parts = append(parts, "create the pair CA in "+b.c.RP(pairca.CACertFile)+" (its key 0600)")
		if state == stOK {
			state = stWould
		}
	default:
		if _, _, err := pairca.Ensure(b.c.Root(), b.m.Hostname, b.c.Now()); err != nil {
			return result{state: stRefused, detail: err.Error()}
		}
		parts = append(parts, "created the pair CA in "+b.c.RP(pairca.CACertFile))
		if state == stOK {
			state = stChanged
		}
	}
	parts = append(parts, "tunnel keys: made by the first apply on this node")
	return result{state: state, detail: strings.Join(parts, "; ")}
}

// ensure makes one secret file: created when absent, left alone when present and sound, rotated only on request (with a backup). The content is
// never printed.
func (b *boot) ensure(it item, do bool) (string, string) {
	c := b.c
	if _, err := os.Stat(it.path); err == nil {
		if err := secretMode(c, it.path); err != nil {
			return stRefused, err.Error()
		}
		data, err := os.ReadFile(it.path)
		if err != nil {
			return stRefused, err.Error()
		}
		if err := it.valid(strings.TrimSpace(string(data))); err != nil {
			return stRefused, fmt.Sprintf("%s in %s is not usable: %v (bootstrap does not overwrite it; fix it or use --rotate-ha-secret)", it.label, it.path, err)
		}
		if !it.rotate {
			return stOK, it.label + " present in " + it.path
		}
		if !do {
			return stWould, "rotate the " + it.label + " in " + it.path + " (backed up first)"
		}
		bk, err := backup(c, it.path)
		if err != nil {
			return stRefused, "cannot back up " + it.path + ": " + err.Error()
		}
		if err := b.write(it); err != nil {
			return stRefused, err.Error()
		}
		return stChanged, "rotated the " + it.label + " in " + it.path + "; the old one is in " + bk
	} else if !errors.Is(err, os.ErrNotExist) {
		return stRefused, err.Error()
	}
	if !do {
		return stWould, "create the " + it.label + " in " + it.path + " (mode 0600)"
	}
	if err := b.write(it); err != nil {
		return stRefused, err.Error()
	}
	return stChanged, "created the " + it.label + " in " + it.path + " (mode 0600)"
}

func (b *boot) write(it item) error {
	v, err := it.gen()
	if err != nil {
		return err
	}
	if err := ensureDir(filepath.Dir(it.path), 0o755); err != nil {
		return err
	}
	return atomicWrite(it.path, []byte(v+"\n"), 0o600)
}

func (b *boot) takeover(do bool) result {
	if b.a.Bool("no-takeover") {
		return result{state: stOK, detail: "skipped (--no-takeover)"}
	}
	managed, pending := host.Managed(b.c)
	switch {
	case pending:
		return result{state: stTodo, detail: "waiting for you: dmzctl host confirm (the dead-man timer is running)"}
	case managed:
		return result{state: stOK, detail: "dmzd already manages the interfaces"}
	}
	if !do {
		return result{state: stWould, detail: "dmzctl host takeover (NetworkManager off, systemd-networkd on, config applied; rolls back by itself in " + b.windowStr() + " minutes unless confirmed)"}
	}
	root := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE"}}, Subs: []*cli.Spec{host.Spec()}}
	args := takeoverArgs(b.path, b.windowStr(), b.a.Bool("rename-links"), b.a.List("keep"))
	if rc := cli.Execute(b.c, root, args); rc != 0 {
		return result{state: stRefused, detail: "dmzctl host takeover failed (it rolled back; see above)"}
	}
	return result{state: stChanged, detail: "interfaces handed to dmzd; run `dmzctl host confirm` within " + b.windowStr() + " minutes"}
}

func (b *boot) windowStr() string {
	if w := b.a.Str("window"); w != "" {
		return w
	}
	return "10"
}

// ------------------------------------------------------------------ pairing (primary)

func (b *boot) loadPairing() (Pairing, bool) {
	var p Pairing
	raw, err := os.ReadFile(b.c.RP(pairingPath))
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return Pairing{}, false
	}
	return p, true
}

func (b *boot) resetPairing() { _ = os.Remove(b.c.RP(pairingPath)) }

func (b *boot) pairing(do bool) result {
	if b.role != "primary" {
		return result{state: stOK, detail: "not an HA primary: no token to issue"}
	}
	now := b.c.Now()
	p, have := b.loadPairing()
	renew := b.a.Bool("new-token")
	switch {
	case have && p.Used != 0 && !renew:
		return result{state: stOK, detail: "a secondary paired at " + stamp(time.Unix(p.Used, 0)) + " (--new-token to pair another node)"}
	case have && p.valid(now) && !renew && !b.a.Bool("rotate"):
		return result{state: stOK, detail: "token valid until " + stamp(time.Unix(p.Expiry, 0))}
	}
	if _, err := b.hostKeyFP(); err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	if !do {
		return result{state: stWould, detail: "issue a pairing token (valid " + fmt.Sprint(b.a.Int("ttl")) + " minutes; no secret in it)"}
	}
	fp, err := b.hostKeyFP()
	if err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	nonce, err := NewNonce()
	if err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	t := Token{Addr: b.m.Ha.Link.Addr.Addr.String(), FP: fp, Expiry: now.Add(time.Duration(b.a.Int("ttl")) * time.Minute).Unix(), Nonce: nonce,
		Vrid: b.m.Ha.Vrid, VIP: b.m.Ha.VipLan.String(), MID: LocalFacts(b.c, b.m).MachineIDHash, Iface: b.m.Ha.Link.Name}
	rec := Pairing{Token: t.Encode(), Nonce: nonce, Expiry: t.Expiry}
	raw, _ := json.Marshal(rec)
	if err := ensureDir(filepath.Dir(b.c.RP(stateDir)), 0o755); err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	if err := ensureDir(b.c.RP(stateDir), 0o700); err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	if err := atomicWrite(b.c.RP(pairingPath), raw, 0o600); err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	return result{state: stChanged, detail: "issued a pairing token, valid until " + stamp(time.Unix(t.Expiry, 0))}
}

func (b *boot) hostKeyFP() (string, error) {
	raw, err := os.ReadFile(b.c.RP(hostKeyPub))
	if err != nil {
		return "", fmt.Errorf("no ed25519 SSH host key (%s): run ssh-keygen -A, then bootstrap again", hostKeyPub)
	}
	typ, blob, ok := pubFields(string(raw), 0)
	if !ok || typ != "ssh-ed25519" {
		return "", fmt.Errorf("%s is not an ssh-ed25519 public key", hostKeyPub)
	}
	return Fingerprint(blob)
}

// ------------------------------------------------------------------ pair the link-local link (Q-HA-10)

const guardUnit = "dmz-ha-guard.service"

// linkpair runs `dmzctl ha pair` for a link-local pair, after the join (the sync key signs the hello) and the takeover (the HA link is up), and before the
// overlay, which needs the pin (Q-HA-9, Q-HA-10). The pair command shares the heartbeat's UDP port, so a running guard is stopped around it and started
// again afterwards (the guard's control-socket hand-over stays open, docs/dev/design/ha-linklocal.md). The code compare stays with the operator.
func (b *boot) linkpair(do bool) result {
	m := b.m
	if m == nil || m.Ha == nil || b.role == "standalone" {
		return result{state: stOK, detail: "no HA: nothing to pair"}
	}
	if m.Ha.SyncKeyFile == "" { // the hello is signed with the sync key (Q-HA-9); a pair that names none cannot pair yet (decision Q-HA-26)
		return result{state: stOK, detail: "skipped: node.yml names no ha.sync_key_file, which signs the pairing hello (Q-HA-26); add it, bootstrap again, then run dmzctl ha pair"}
	}
	if pairing.EffectivePin(m.Ha.PeerKey, pairing.LoadPin(b.c.RP(paths.HAPeerPin))) != "" {
		return result{state: stOK, detail: "the peer's key is pinned"}
	}
	if b.a.Bool("no-takeover") {
		return result{state: stOK, detail: "skipped (--no-takeover): run dmzctl ha pair once the HA link is up"}
	}
	if !do {
		return result{state: stWould, detail: "dmzctl ha pair (run on both nodes at about the same time; compare the code on both consoles); dmz-ha-guard is stopped meanwhile"}
	}
	// report-51: without the HA interface the pair command waits 10 s for a link-local address and blames DAD; say what is missing instead
	if name := m.Ha.Link.Name; name != "" {
		if _, err := b.c.Exec(5*time.Second, "ip", "link", "show", "dev", name); err != nil {
			return result{state: stRefused, detail: "the HA link " + name + " does not exist on this box: the takeover names the NICs (dmzctl host status says whether it ran; " +
				"a NIC that keeps its kernel name needs `dmzctl bootstrap --rename-links` from the console, or a reboot)"}
		}
	}
	_, err := b.c.Exec(10*time.Second, "systemctl", "is-active", "--quiet", guardUnit)
	wasActive := err == nil
	if wasActive {
		if _, err := b.c.Exec(30*time.Second, "systemctl", "stop", guardUnit); err != nil {
			return result{state: stRefused, detail: "cannot stop " + guardUnit + " for the pairing: " + err.Error()}
		}
	}
	root := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE"}}, Subs: []*cli.Spec{hactl.Spec()}}
	rc := cli.Execute(b.c, root, []string{"-c", b.path, "ha", "pair"})
	if wasActive {
		if _, err := b.c.Exec(30*time.Second, "systemctl", "start", guardUnit); err != nil {
			b.c.Printf("warning: %s did not start again: %v\n", guardUnit, err)
		}
	}
	if rc != 0 {
		return result{state: stRefused, detail: "dmzctl ha pair did not pin the peer (see above); run bootstrap again once the other node runs it too"}
	}
	if ok, err := sealflag.AutoSeal(b.c.RP(paths.HASealFile), b.c.RP(paths.HAPairLog), b.role, "bootstrap", b.c.Now()); err != nil { // R-HA-53: the primary by its configured role
		b.c.Printf("warning: the pair is paired but the seal could not be set: %v (dmzctl ha seal on)\n", err)
	} else if ok {
		return result{state: stChanged, detail: "the peer's key is pinned; this node (the primary) is sealed: `" + sealflag.Command + "` before changing the pair's secrets"}
	}
	return result{state: stChanged, detail: "the peer's key is pinned"}
}

// ------------------------------------------------------------------ the end

func (b *boot) summary() {
	c := b.c
	if b.forPair {
		b.forPairSummary()
		return
	}
	if b.m == nil {
		return
	}
	if b.role == "primary" {
		p, ok := b.loadPairing()
		switch {
		case ok && p.valid(c.Now()):
			c.Printf("\nPairing token (valid until %s):\n\n  %s\n\nOn the secondary, with its own node.yml in place:\n\n  dmzctl bootstrap --join %s\n", stamp(time.Unix(p.Expiry, 0)), p.Token, p.Token)
		case ok && p.Used != 0:
			// report-114 (field, 2026-12-08): a used token is never shown again, and a join that stopped halfway leaves it used; say so and how to get another.
			c.Printf("\nNo pairing token to show: the last one was used at %s. A node that has not joined needs a new one: dmzctl bootstrap --new-token\n", stamp(time.Unix(p.Used, 0)))
		case ok:
			c.Printf("\nNo pairing token to show: the last one expired at %s. For a new one: dmzctl bootstrap --new-token\n", stamp(time.Unix(p.Expiry, 0)))
		default:
			c.Println("\nNo pairing token has been issued yet. The secondary needs one: dmzctl bootstrap --new-token")
		}
	}
	if _, pending := host.Managed(c); pending {
		c.Println("\nThe takeover waits for you. Check that you can still reach this box, then: dmzctl host confirm")
	}
}

// LocalFacts are this node's facts for the pair check (Q-HA-9); the raw machine-id is read and hashed here and goes no further.
func LocalFacts(c *cli.Ctx, m *model.Model) pairing.PairFacts {
	raw, _ := os.ReadFile(c.RP("/etc/machine-id"))
	return pairing.PairFacts{MachineIDHash: pairing.MachineIDHash(string(raw), pairing.Salt(m.Ha.Vrid)), HAInterfaceName: m.Ha.Link.Name}
}

// takeoverArgs is the argv of the `host takeover` bootstrap runs: --rename-links and each --keep UNIT pass through (R-CLI-68).
func takeoverArgs(path, window string, rename bool, keep []string) []string {
	args := []string{"-c", path, "host", "takeover", "--window", window}
	if rename {
		args = append(args, "--rename-links")
	}
	for _, k := range keep {
		args = append(args, "--keep", k)
	}
	return args
}
