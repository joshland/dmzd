// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/hassh"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// `ha peer recover` (R-HA-54, R-HA-55): a pair whose takeover or join failed halfway is diagnosed and a plan of console steps printed. The command
// reads and compares; it writes nothing and never decides which node's secrets are the right ones. Secret content is never printed, only presence,
// mode, length and a sha256 prefix.

// Files recover reads besides the ones the document names.
const (
	recPairingFile  = "/var/lib/dmz/bootstrap/pairing.json" // the primary's record of the token it issued (bootstrap)
	recJoinedFile   = "/var/lib/dmz/bootstrap/joined.json"  // the secondary's record of a join: hashes of what it wrote
	recTakeoverFile = "/var/lib/dmz/takeover-status.json"   // R-CLI-54
	recSealFile     = "/var/lib/dmz/ha/seal.json"           // `ha seal` (a sealed node refuses overwrites); only read here
	recSyncKeyMin   = 32
	// RecoverReportCmd is what --via runs on the peer: the same diagnosis as JSON, hashes only.
	RecoverReportCmd = "dmzctl ha peer recover --report"
)

// Item states, one word each.
const (
	recOK      = "ok"
	recMissing = "MISSING"
	recDiffers = "DIFFERS"
	recUnknown = "unknown"
)

// RecItem is one line of the diagnosis. Hash is a sha256 prefix of a file's bytes ("" when there is none or the item is not a file).
type RecItem struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	Hash   string `json:"hash,omitempty"`
	// Unrenamed is, for the ha link, the kernel name of the NIC that has the configured MAC but not the configured name.
	Unrenamed string `json:"unrenamed,omitempty"`
}

// RecReport is what one node knows about itself. It carries no secret content, so a peer may send it over ssh.
type RecReport struct {
	Host           string    `json:"host"`
	Role           string    `json:"role"`
	VRRP           string    `json:"vrrp,omitempty"` // MASTER, BACKUP, FAULT or "" when unreadable
	Items          []RecItem `json:"items"`
	PairingPresent bool      `json:"pairing_present"` // this node issued a pairing token
	PairingUsed    bool      `json:"pairing_used"`
	JoinedPresent  bool      `json:"joined_present"` // this node joined a primary
	JoinedIntact   bool      `json:"joined_intact"`  // the files joined.json lists still have the hashes it recorded
	Sealed         bool      `json:"sealed"`
}

func (r *RecReport) item(key string) *RecItem {
	for i := range r.Items {
		if r.Items[i].Key == key {
			return &r.Items[i]
		}
	}
	return nil
}

func (r *RecReport) wrong(key string) bool {
	it := r.item(key)
	return it != nil && (it.State == recMissing || it.State == recDiffers)
}

func (r *RecReport) bad() bool {
	for _, i := range r.Items {
		if i.State == recMissing || i.State == recDiffers {
			return true
		}
	}
	return false
}

func hashPrefix(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:])[:12] }

// fileItem reads one file: presence, mode, length and hash. min is the shortest content allowed (0: no rule); secret limits the VRRP secret to 8.
func fileItem(c *cli.Ctx, key, label, path string, min int, vrrp bool) RecItem {
	it := RecItem{Key: key, Label: label}
	fi, err := os.Lstat(c.RP(path))
	if err != nil {
		it.State, it.Detail = recMissing, path+" does not exist"
		return it
	}
	if !fi.Mode().IsRegular() {
		it.State, it.Detail = recDiffers, path+" is not a regular file"
		return it
	}
	raw, err := os.ReadFile(c.RP(path))
	if err != nil {
		it.State, it.Detail = recUnknown, "cannot read "+path+": "+err.Error()
		return it
	}
	n := len(strings.TrimSpace(string(raw)))
	it.Hash, it.State = hashPrefix(raw), recOK
	it.Detail = fmt.Sprintf("%s mode %04o, %d bytes, sha256 %s...", path, fi.Mode().Perm(), n, it.Hash)
	switch {
	case fi.Mode().Perm()&0o077 != 0 && !strings.HasSuffix(path, "public.key"):
		it.State, it.Detail = recDiffers, it.Detail+": mode must be 0600 (chmod 600 "+path+")"
	case min > 0 && n < min:
		it.State, it.Detail = recDiffers, it.Detail+fmt.Sprintf(": at least %d bytes needed", min)
	case vrrp && (n < 1 || n > 8):
		it.State, it.Detail = recDiffers, it.Detail+": the VRRP secret is 1 to 8 characters"
	}
	return it
}

// Collect diagnoses this node (R-HA-54). It reads files and runs `ip link`; it changes nothing.
func Collect(c *cli.Ctx) (*RecReport, error) {
	b, err := config.ReadFile(c.ConfigPath(nil))
	if err != nil {
		return nil, err
	}
	m, err := resolve(b)
	if err != nil {
		return nil, fmt.Errorf("the document is invalid: %v", err)
	}
	if m.Ha == nil {
		return nil, fmt.Errorf("this node is not part of a pair (no ha section)")
	}
	r := &RecReport{Host: m.Hostname, Role: m.Ha.Role}
	if st, err := os.ReadFile(c.RP(paths.HAStateFile)); err == nil {
		r.VRRP = strings.TrimSpace(string(st))
	}
	r.Items = append(r.Items, fileItem(c, "secret", "HA secret", m.Ha.SecretFile, 0, true))
	if m.Ha.SyncKeyFile == "" {
		r.Items = append(r.Items, RecItem{Key: "sync", Label: "sync key", State: recMissing, Detail: "ha.sync_key_file is not set in the document"})
	} else {
		r.Items = append(r.Items, fileItem(c, "sync", "sync key", m.Ha.SyncKeyFile, recSyncKeyMin, false))
	}
	for _, t := range m.Tunnels() {
		for _, f := range []string{"private", "public"} {
			r.Items = append(r.Items, fileItem(c, "tunnel/"+t.Name+"/"+f, "tunnel "+t.Name+" "+f, filepath.Join(t.KeyDir(), f+".key"), 0, false))
		}
	}
	// the HA link interface
	li := RecItem{Key: "link", Label: "ha link " + m.Ha.Link.Name}
	if res := c.ExecRaw(5*time.Second, apply.Cmd{Argv: []string{"ip", "-br", "link", "show", "dev", m.Ha.Link.Name}}); res.Err != nil || res.Code != 0 {
		li.State, li.Detail = recMissing, "no interface "+m.Ha.Link.Name+" on this node"
		// The NIC the document means may be here under its kernel name: the config names it, nothing has renamed it yet (a NIC added after the takeover).
		if kn := nicByMAC(c, m.Ha.Link.Mac); kn != "" {
			li.Unrenamed = kn
			li.Detail = "the NIC with MAC " + m.Ha.Link.Mac + " is here as " + kn + ", not renamed to " + m.Ha.Link.Name + " yet"
		}
	} else {
		li.State, li.Detail = recOK, strings.TrimSpace(res.Stdout)
		if li.Detail == "" {
			li.Detail = "present"
		}
	}
	r.Items = append(r.Items, li)
	// the peer pin
	pin := RecItem{Key: "pin", Label: "peer pin"}
	if _, err := os.Stat(c.RP(paths.HAPeerPin)); err != nil {
		pin.State, pin.Detail = recMissing, paths.HAPeerPin+" does not exist (the pair is not paired)"
	} else {
		pin.State, pin.Detail = recOK, paths.HAPeerPin
	}
	r.Items = append(r.Items, pin)
	// the takeover
	tk := RecItem{Key: "takeover", Label: "takeover"}
	if raw, err := os.ReadFile(c.RP(recTakeoverFile)); err != nil {
		tk.State, tk.Detail = recOK, "no takeover recorded"
	} else {
		var st struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(raw, &st)
		switch st.State {
		case "done", "confirmed":
			tk.State, tk.Detail = recOK, st.State
		case "":
			tk.State, tk.Detail = recUnknown, recTakeoverFile+" is not readable"
		default:
			tk.State, tk.Detail = recDiffers, "the last takeover is "+st.State+" (dmzctl host takeover --status)"
		}
	}
	r.Items = append(r.Items, tk)
	// bootstrap state
	var pr struct {
		Used int64 `json:"used"`
	}
	if raw, err := os.ReadFile(c.RP(recPairingFile)); err == nil && json.Unmarshal(raw, &pr) == nil {
		r.PairingPresent, r.PairingUsed = true, pr.Used != 0
	}
	var jr struct {
		Hashes map[string]string `json:"hashes"`
	}
	if raw, err := os.ReadFile(c.RP(recJoinedFile)); err == nil && json.Unmarshal(raw, &jr) == nil {
		r.JoinedPresent, r.JoinedIntact = true, len(jr.Hashes) > 0
		for k, want := range jr.Hashes {
			if got, ok := recHash(c, m, k); ok && got != want {
				r.JoinedIntact = false
			}
		}
	}
	bs := RecItem{Key: "bootstrap", Label: "bootstrap"}
	switch {
	case r.PairingPresent && r.PairingUsed:
		bs.State, bs.Detail = recOK, "this node issued the pairing token and a secondary used it"
	case r.PairingPresent:
		bs.State, bs.Detail = recUnknown, "this node issued a pairing token that no secondary has used"
	case r.JoinedPresent && r.JoinedIntact:
		bs.State, bs.Detail = recOK, "joined a primary; the files are as the join wrote them"
	case r.JoinedPresent:
		bs.State, bs.Detail = recDiffers, "joined a primary, but a file the join wrote has changed since"
	default:
		bs.State, bs.Detail = recUnknown, "no pairing.json and no joined.json: bootstrap did not make or pull the secrets"
	}
	r.Items = append(r.Items, bs)
	// the seal, when `ha seal` has written one
	if _, err := os.Stat(c.RP(recSealFile)); err == nil {
		r.Sealed = true
		r.Items = append(r.Items, RecItem{Key: "seal", Label: "seal", State: recOK, Detail: "sealed: unseal it first (dmzctl ha seal off) before any secret is overwritten"})
	}
	return r, nil
}

// recHash maps a joined.json key to the sha256 of that file today; ok is false for a key recover does not know.
func recHash(c *cli.Ctx, m *model.Model, key string) (string, bool) {
	var p string
	switch f := strings.Split(key, "/"); {
	case key == "secret":
		p = m.Ha.SecretFile
	case key == "sync":
		p = m.Ha.SyncKeyFile
	case len(f) == 3 && f[0] == "tunnel" && !strings.ContainsAny(f[1], "."):
		p = "/etc/dmz/wg/" + f[1] + "/" + f[2] + ".key"
	default:
		return "", false
	}
	raw, err := os.ReadFile(c.RP(p))
	if err != nil {
		return "", true
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), true
}

// Conflicts lists the contradictions in the evidence (R-HA-55). With p nil only this node's own evidence is read.
func Conflicts(l, p *RecReport) []string {
	var out []string
	if p != nil && l.Role == "primary" && p.Role == "primary" {
		out = append(out, "both nodes are configured as primary")
	}
	if p != nil && l.PairingPresent && p.PairingPresent {
		out = append(out, "both nodes issued a pairing token")
	}
	if p != nil && l.VRRP == "MASTER" && p.VRRP == "MASTER" {
		out = append(out, "both nodes say MASTER")
	}
	if l.VRRP == "MASTER" && !l.PairingPresent && l.JoinedPresent {
		out = append(out, "this node is serving (MASTER) but it joined a primary: it is not the node that issued the secret")
	}
	if p != nil && p.VRRP == "MASTER" && !p.PairingPresent && p.JoinedPresent {
		out = append(out, "the peer is serving (MASTER) but it joined a primary: it is not the node that issued the secret")
	}
	return out
}

// recCompare lists the keys both nodes have with different hashes, and those only one node has. Hashes only.
func recCompare(l, p *RecReport) (diff, only []string) {
	for _, a := range l.Items {
		if a.Key != "secret" && a.Key != "sync" && !strings.HasPrefix(a.Key, "tunnel/") {
			continue
		}
		b := p.item(a.Key)
		switch {
		case b == nil:
		case a.Hash != "" && b.Hash == "":
			only = append(only, a.Key+" (here only)")
		case a.Hash == "" && b.Hash != "":
			only = append(only, a.Key+" (peer only)")
		case a.Hash != "" && a.Hash != b.Hash:
			diff = append(diff, a.Key)
		}
	}
	sort.Strings(diff)
	sort.Strings(only)
	return diff, only
}

// Render prints the diagnosis, the evidence and the plan and returns the exit code: 0 when nothing is wrong, 1 when something is (R-HA-54, R-HA-55).
// p is nil without --via; peerErr says why the peer could not be read.
func Render(c *cli.Ctx, l, p *RecReport, peerErr error, via string) int {
	c.Printf("Node %s (%s, vrrp %s)\n\nDiagnosis (this node)\n", l.Host, orDash(l.Role), orDash(l.VRRP))
	for _, it := range l.Items {
		c.Printf("  %-8s %-26s %s\n", it.State, it.Label, it.Detail)
	}
	var diff, only []string
	switch {
	case p != nil:
		diff, only = recCompare(l, p)
		c.Printf("\nCompared with the peer %s (%s), by hash only\n", via, p.Host)
		for _, k := range diff {
			c.Printf("  %-8s %-26s here %s..., peer %s...\n", recDiffers, k, l.item(k).Hash, p.item(k).Hash)
		}
		for _, k := range only {
			c.Printf("  %-8s %s\n", recMissing, k)
		}
		for _, it := range p.Items {
			if it.State == recMissing || it.State == recDiffers {
				c.Printf("  %-8s peer: %s: %s\n", it.State, it.Label, it.Detail)
			}
		}
		if len(diff) == 0 && len(only) == 0 {
			c.Printf("  %-8s every secret and key both nodes have carries the same hash\n", recOK)
		}
	case peerErr != nil:
		c.Printf("\nCompared with the peer %s\n  %-8s %v\n", via, recUnknown, peerErr)
	}
	c.Printf("\nEvidence\n  issuer   %s\n", issuerText(l, p))
	if l.JoinedPresent {
		c.Printf("  join     joined.json is here; %s\n", map[bool]string{true: "its hashes still match the files", false: "a file it lists has changed or is gone"}[l.JoinedIntact])
	}
	c.Printf("  vrrp     this node: %s", orDash(l.VRRP))
	if p != nil {
		c.Printf("; the peer: %s", orDash(p.VRRP))
	}
	c.Println()
	if l.Sealed || (p != nil && p.Sealed) {
		c.Println("  seal     a sealed node refuses to have its secrets overwritten: unseal it first (dmzctl ha seal off)")
	}
	cf := Conflicts(l, p)
	bad := l.bad() || len(diff) > 0 || len(only) > 0 || (p != nil && p.bad())
	c.Printf("\nPlan (nothing was changed; do the steps yourself, in this order)\n")
	if !bad && len(cf) == 0 {
		c.Println("  Nothing is wrong in what was checked. To confirm: dmzctl converged")
		return 0
	}
	if len(cf) > 0 {
		c.Println("  I can't tell which node holds the right secret:")
		for _, s := range cf {
			c.Println("    - " + s)
		}
		c.Println("  If you trust node A, the other node's HA secret, sync key and tunnel keys are replaced by A's (backed up first); what only the other node")
		c.Println("  held is gone from the pair. If you trust the other node, A's are replaced the same way. There is no default: you decide on the consoles.")
		c.Println()
	}
	planSteps(c, l, p, diff, only, len(cf) > 0)
	return 1
}

func issuerText(l, p *RecReport) string {
	switch {
	case l.PairingPresent && p != nil && p.PairingPresent:
		return "both nodes hold a pairing.json"
	case l.PairingPresent:
		return "this node issued the pairing token (pairing.json is here)"
	case p != nil && p.PairingPresent:
		return "the peer issued the pairing token (pairing.json is there)"
	case p != nil:
		return "unknown: neither node has a pairing.json"
	}
	return "unknown: this node has no pairing.json (add --via ADDR to ask the peer)"
}

// planSteps prints the five steps in their fixed order (R-HA-54): a step with nothing to do says so.
func planSteps(c *cli.Ctx, l, p *RecReport, diff, only []string, conflict bool) {
	secBad := l.wrong("secret") || l.wrong("sync") || len(diff) > 0 || len(only) > 0
	for _, it := range l.Items {
		if strings.HasPrefix(it.Key, "tunnel/") && (it.State == recMissing || it.State == recDiffers) {
			secBad = true
		}
	}
	c.Println("  1. Secrets")
	switch {
	case !secBad && !conflict:
		c.Println("     Nothing to do.")
	case conflict || len(diff) > 0:
		if l.Sealed || (p != nil && p.Sealed) {
			c.Println("     On each sealed node first: dmzctl ha seal off")
		}
		c.Println("     Decide which node is right. On that node:        dmzctl bootstrap --new-token      (prints a pairing token; it holds no secret)")
		c.Println("     On the other node:   dmzctl bootstrap --join TOKEN --rotate-ha-secret --replace-keys")
		c.Println("     (bootstrap backs up what it replaces to /var/lib/dmz/backup.) Do not copy the files by hand.")
	default:
		if l.Sealed {
			c.Println("     This node is sealed first: dmzctl ha seal off")
		}
		c.Println("     A missing file: on the primary dmzctl bootstrap makes it; on the secondary dmzctl bootstrap --join TOKEN pulls it")
		c.Println("     (add --primary ADDR, the primary's LAN address, when the HA link is not up yet).")
		c.Println("     A file with the wrong mode: chmod 600 FILE")
	}
	c.Println("  2. Links")
	switch {
	case l.item("link") != nil && l.item("link").Unrenamed != "":
		// R-HA-54: the role is `ha` (not the name ha0), and its MAC is right: the step is the rename. R-APPLY-10: the apply holds HA without the
		// secrets of step 1 and still renames the NIC and gives it its address.
		c.Println("     The configuration already matches this NIC; it only has to be renamed. From the console, no secrets needed:")
		c.Println("     dmzctl apply -e dmz_rename_links=true   (renames it and gives it its address; HA is held until step 1 is done)")
		c.Println("     or, the name only, at runtime: dmzctl iface rename ha")
	case l.wrong("link"):
		c.Println("     dmzctl iface list                (the NICs this node has; find the one on the HA cable)")
		c.Println("     dmzctl iface assign ha NIC       (the role is ha; it shows the node.yml change first)")
	default:
		c.Println("     Nothing to do.")
	}
	c.Println("  3. Apply under the rollback window")
	if secBad || l.wrong("link") || l.wrong("takeover") || conflict {
		c.Println("     dmzctl apply --check             (what would change)")
		c.Println("     dmzctl apply --window 10         (then within 10 minutes: dmzctl confirm)")
	} else {
		c.Println("     Nothing to do.")
	}
	c.Println("  4. Pairing")
	if l.wrong("pin") || (p != nil && p.wrong("pin")) || conflict {
		c.Println("     dmzctl ha pair                   (compare the code on both consoles; it pins the peer's key)")
	} else {
		c.Println("     Nothing to do.")
	}
	c.Println("  5. Check")
	c.Println("     dmzctl converged                 (on both nodes; exit 0 means settled)")
	c.Println("     Run `dmzctl ha peer recover` again after each step: it changes nothing and prints what is left.")
}

// runRecover is `ha peer recover` (R-HA-54, R-HA-55).
func runRecover(c *cli.Ctx, a *cli.Args) int {
	if !isRoot() {
		return c.Failf("ha peer recover reads the secret files to hash them: run it with sudo (sudo dmzctl ha peer recover)")
	}
	l, err := Collect(c)
	if err != nil {
		return c.Fail(err)
	}
	if a.Bool("report") { // the peer's side of --via: JSON, hashes only
		raw, _ := json.Marshal(l)
		c.Println(string(raw))
		return 0
	}
	var p *RecReport
	var perr error
	via := a.Str("via")
	if via != "" {
		login, host, err := parseTarget(via, c.Env("SUDO_USER"), "")
		if err != nil {
			return c.Fail(err)
		}
		in := bufio.NewReader(c.Stdin)
		ask := func(q string) bool {
			if a.Bool("yes") {
				return true
			}
			fmt.Fprint(c.Stderr, q+" [y/N] ")
			line, _ := in.ReadString('\n')
			l := strings.ToLower(strings.TrimSpace(line))
			return l == "y" || l == "yes"
		}
		p, perr = peerReport(c, login, host, ask)
	}
	return Render(c, l, p, perr, via)
}

// peerReport asks the peer for its report over ssh; the host key is confirmed and pinned by hassh.Open as bootstrap --join does.
func peerReport(c *cli.Ctx, login, host string, ask func(string) bool) (*RecReport, error) {
	r, err := newSession(c, login, host, ask)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if s, ok := r.(*hassh.Session); ok {
		if err := sudo(c, s, host); err != nil {
			return nil, err
		}
	}
	return fetchReport(c, r)
}

func fetchReport(c *cli.Ctx, r hassh.Remote) (*RecReport, error) {
	c.Printf("  [%s] # %s\n", r.Dest(), RecoverReportCmd)
	o, e, err := r.Run(c.Ctx, RecoverReportCmd, nil, true)
	lines := strings.Split(strings.TrimSpace(o), "\n")
	var rep RecReport
	if jerr := json.Unmarshal([]byte(lines[len(lines)-1]), &rep); jerr != nil {
		if err == nil {
			err = jerr
		}
		return nil, fmt.Errorf("the peer gave no report (%v %s): is this build on it too?", err, strings.TrimSpace(e))
	}
	return &rep, nil
}

// nicByMAC is the kernel name of the NIC with this MAC, or "" (the MAC is lower case in the model, as in sysfs).
func nicByMAC(c *cli.Ctx, mac string) string {
	if mac == "" {
		return ""
	}
	ents, _ := os.ReadDir(c.RP("/sys/class/net"))
	for _, e := range ents {
		b, err := os.ReadFile(c.RP("/sys/class/net/" + e.Name() + "/address"))
		if err == nil && strings.EqualFold(strings.TrimSpace(string(b)), mac) {
			return e.Name()
		}
	}
	return ""
}
