// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/hassh"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// bundle is what the primary hands over inside the SSH session (never on a screen or in a log). Secrets are base64 of the file content, trimmed.
type bundle struct {
	V       int       `json:"v"`
	Vrid    int64     `json:"vrid"`
	VIP     string    `json:"vip"`
	Peer    string    `json:"peer"`
	Secret  string    `json:"secret"`
	Sync    string    `json:"sync,omitempty"`
	Tunnels []bTunnel `json:"tunnels"`
	Missing []string  `json:"missing,omitempty"` // tunnels the primary has no key for yet
	// Files are the common secret files of R-SEC-47 (every `*_file` of R-SEC-41 but the HA secret and sync key, which have their own fields, and
	// the per-node ones), by the path the document names; an older secondary ignores them.
	Files []bFile `json:"files,omitempty"`
	// CACert and CAKey are the pair CA (R-API-18, Q-SEC-6: a common secret, R-SEC-47), base64 of the trimmed PEM; absent when the primary has none.
	// An older secondary ignores them; the next `ha peer setup` carries the CA then.
	CACert string `json:"ca_cert,omitempty"`
	CAKey  string `json:"ca_key,omitempty"`
}

// bFile is one common secret file: the path the document names and the trimmed content, base64.
type bFile struct {
	Path string `json:"path"`
	Data string `json:"data"`
}

// commonRefs are the secret files of a document that the bundle carries (R-SEC-47): every reference of secretfiles.Needed but the HA secret and
// sync key (sent in their own fields) and the per-node ones, one per path, in document order.
func commonRefs(doc any) []secretfiles.Ref {
	var out []secretfiles.Ref
	seen := map[string]bool{}
	for _, r := range secretfiles.Needed(doc) {
		if r.Pattern == secretfiles.KeyHAAuth || r.Pattern == secretfiles.KeyHASync || secretfiles.PerNode(r.Pattern) || seen[r.Path] {
			continue
		}
		seen[r.Path] = true
		out = append(out, r)
	}
	// ha.witness_lease without key_file uses the default witness key file: it is a common secret like the named ones (contract ha-lease 9.7, R-SEC-47)
	if wl := witnessLeaseMap(doc); wl != nil {
		if _, named := wl.Get("key_file"); !named && !seen[model.DefaultWitnessKeyFile] {
			out = append(out, secretfiles.Ref{Path: model.DefaultWitnessKeyFile, Key: "ha.witness_lease.key_file", Pattern: secretfiles.KeyHAWit,
				Purpose: "key of the lease witness", Kind: "hex"})
		}
	}
	return out
}

// witnessLeaseMap is the ha.witness_lease mapping of a loaded document, nil when there is none.
func witnessLeaseMap(doc any) *config.Map {
	m, _ := doc.(*config.Map)
	if m == nil {
		return nil
	}
	h, _ := m.Get("ha")
	hm, _ := h.(*config.Map)
	if hm == nil {
		return nil
	}
	w, _ := hm.Get("witness_lease")
	wm, _ := w.(*config.Map)
	return wm
}

type bTunnel struct {
	Name    string `json:"name"`
	Private string `json:"private"`
	Public  string `json:"public"`
}

// joined is the secondary's record of a completed join: what it was paired with and the hashes of what it wrote.
type joined struct {
	Addr   string            `json:"addr"`
	FP     string            `json:"fp"`
	At     int64             `json:"at"`
	Hashes map[string]string `json:"hashes"`
}

// target is one file the join writes.
type target struct {
	key, label, path string
	mode             os.FileMode
	data             []byte
	flag             string // the flag that allows replacing a different file: rotate-ha-secret or replace-keys
	secretDir        bool   // a secret file of R-SEC-41: its directory is made as secretfiles.PrepareDir makes it (0700; /etc/dmz/ha 0750 group systemd-network)
}

func (b *boot) secondarySecrets(do bool) result {
	c, m := b.c, b.m
	tok := b.a.Str("join")
	secret := c.RP(m.Ha.SecretFile)
	if tok == "" {
		if _, err := os.Stat(secret); err != nil {
			return result{state: stRefused, detail: "the HA secret " + secret + " is missing: on the primary run `dmzctl bootstrap`, then here `dmzctl bootstrap --join TOKEN`, with `--primary ADDR` (the primary's LAN address) when the HA link is not up yet"}
		}
		if err := secretMode(c, secret); err != nil {
			return result{state: stRefused, detail: err.Error()}
		}
		if raw, _ := os.ReadFile(secret); vrrpValid(strings.TrimSpace(string(raw))) != nil {
			return result{state: stRefused, detail: "the HA secret in " + secret + " is not 1 to 8 characters"}
		}
		return result{state: stOK, detail: "HA secret present in " + secret + " (not compared with the primary: --join TOKEN does that)"}
	}
	t, err := ParseToken(tok, c.Now())
	if err != nil {
		return result{state: stRefused, detail: err.Error()}
	}
	switch {
	case t.Addr != m.Ha.Peer.String():
		return result{state: stRefused, detail: fmt.Sprintf("the token is from %s but this node's ha.peer is %s", t.Addr, m.Ha.Peer)}
	case t.Vrid != m.Ha.Vrid:
		return result{state: stRefused, detail: fmt.Sprintf("the primary's ha.vrid is %d, this node's is %d", t.Vrid, m.Ha.Vrid)}
	case t.VIP != m.Ha.VipLan.String():
		return result{state: stRefused, detail: fmt.Sprintf("the primary's ha.vip.lan is %s, this node's is %s", t.VIP, m.Ha.VipLan)}
	}
	// Q-HA-9: an absent peer fact (an older token) skips its check.
	if fs := pairing.CheckPair(LocalFacts(c, m), pairing.PairFacts{MachineIDHash: t.MID, HAInterfaceName: t.Iface}, m.Ha.LinkLocal()); len(fs) > 0 {
		return result{state: stRefused, detail: fs[0].Message}
	}
	if j, ok := b.loadJoined(); ok && j.Addr == t.Addr && !b.a.Bool("rotate") && !b.a.Bool("replace-keys") && b.joinedIntact(j) {
		return result{state: stOK, detail: "joined " + t.Addr + " at " + stamp(time.Unix(j.At, 0)) + "; the files are as they were written"}
	}
	if !do {
		return result{state: stWould, detail: "pull the HA secret and the tunnel keys from " + t.Addr + " over SSH (host key " + t.FP + " pinned); nothing is replaced unless identical or you allow it"}
	}
	return b.pull(t)
}

func (b *boot) loadJoined() (joined, bool) {
	var j joined
	raw, err := os.ReadFile(b.c.RP(joinedPath))
	if err != nil || json.Unmarshal(raw, &j) != nil {
		return joined{}, false
	}
	return j, true
}

// joinedIntact: every file the join wrote still has the content it had.
func (b *boot) joinedIntact(j joined) bool {
	if len(j.Hashes) == 0 {
		return false
	}
	for _, t := range b.targetPaths() {
		want, ok := j.Hashes[t.key]
		if !ok {
			continue
		}
		raw, err := os.ReadFile(t.path)
		if err != nil || sum(raw) != want {
			return false
		}
	}
	return true
}

func (b *boot) targetPaths() []target {
	m, c := b.m, b.c
	out := []target{{key: "secret", path: c.RP(m.Ha.SecretFile)}}
	if m.Ha.SyncKeyFile != "" {
		out = append(out, target{key: "sync", path: c.RP(m.Ha.SyncKeyFile)})
	}
	for _, t := range m.Tunnels() {
		kd := c.RP(t.KeyDir())
		out = append(out, target{key: "tunnel/" + t.Name + "/private", path: filepath.Join(kd, "private.key")},
			target{key: "tunnel/" + t.Name + "/public", path: filepath.Join(kd, "public.key")})
	}
	// R-API-18: the pair CA, when the join carried it (a record without its hashes skips them)
	out = append(out, target{key: "ca/key", path: c.RP(pairca.CAKeyFile)}, target{key: "ca/cert", path: c.RP(pairca.CACertFile)})
	return out
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if len(l) > 160 {
		l = l[:160]
	}
	return l
}

// pull is the secondary's side of Q-CLI-13: pin the primary's host key to the token's fingerprint, ask for the bundle over SSH, compare it with
// what is here, write what is missing, verify by hash and tell the primary it is done.
func (b *boot) pull(t Token) result {
	c := b.c
	refuse := func(f string, a ...any) result { return result{state: stRefused, detail: fmt.Sprintf(f, a...)} }

	// where to connect: the token's HA address, or --primary (the HA link of this node may not be up before its takeover); either way the key is pinned
	dest := t.Addr
	if p := b.a.Str("primary"); p != "" {
		dest = p
	}
	// the host key: scan, compare with the token's fingerprint, pin exactly that key for the connection
	scan := c.ExecRaw(20*time.Second, apply.Cmd{Argv: []string{"ssh-keyscan", "-T", "10", "-t", "ed25519", dest}})
	if scan.Err != nil {
		return refuse("cannot read the SSH host key of %s: %s", dest, firstLine(scan.Err.Error()))
	}
	var blob string
	for _, ln := range strings.Split(scan.Stdout, "\n") {
		if typ, bl, ok := pubFields(ln, 1); ok && typ == "ssh-ed25519" {
			blob = bl
			break
		}
	}
	got, err := Fingerprint(blob)
	if blob == "" || err != nil {
		return refuse("%s offered no ssh-ed25519 host key", dest)
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(t.FP)) != 1 {
		return refuse("the SSH host key of %s is %s but the token says %s: refusing (a wrong host, or someone in between). Nothing was sent.", dest, got, t.FP)
	}
	// report-116 (owner, 2026-12-08: "By defult, root cannot login.  the bootstrap process will need to allow ssh passowrds and sudo passwords."):
	// the admin's own login on the primary, with their key, agent or password, and sudo there (asked once when it needs a password).
	if err := ensureDir(filepath.Dir(c.RP(stateDir)), 0o755); err != nil {
		return refuse("%v", err)
	}
	if err := ensureDir(c.RP(stateDir), 0o700); err != nil {
		return refuse("%v", err)
	}
	login := joinLogin(c, b.a.Str("ssh-user"))
	c.Printf("  logging in to the primary as %s@%s (your key, agent or password; the host key is pinned to the token's)\n", login, dest)
	link, err := dialPrimary(b, login, dest, "ssh-ed25519 "+blob)
	if err != nil {
		return refuse("cannot log in to the primary as %s@%s: %v. The join logs in as an account of yours on the primary (--ssh-user USER, default the account you ran sudo from) with its key or password, and uses sudo there", login, dest, err)
	}
	defer link.Close()
	ask := func(mode string) (string, error) {
		out, errs, err := link.Run(c.Ctx, "dmzctl bootstrap --export-pairing "+mode, []byte(t.Nonce+"\n"), true)
		if err != nil {
			why := firstLine(errs)
			if why == "" {
				why = firstLine(err.Error())
			}
			return "", fmt.Errorf("the primary %s answered %q: %s", dest, mode, why)
		}
		return out, nil
	}

	raw, err := ask("bundle")
	if err != nil {
		return refuse("%v", err)
	}
	var bd bundle
	if json.Unmarshal([]byte(raw), &bd) != nil || bd.V != 1 {
		return refuse("the primary sent an answer this dmzctl cannot read (different versions?)")
	}
	doc, err := cli.LoadConfig(b.path)
	if err != nil {
		return refuse("%v", err)
	}
	ts, done, err := b.installBundle(bd, doc)
	if err != nil {
		return refuse("%v", err)
	}
	// verify: read the files back and compare their hashes with the ones the primary computes from its own
	hraw, err := ask("hashes")
	if err != nil {
		return refuse("written, but %v", err)
	}
	var theirs map[string]string
	if json.Unmarshal([]byte(hraw), &theirs) != nil {
		return refuse("written, but the primary's hashes cannot be read")
	}
	mine := map[string]string{}
	var bad []string
	for _, tg := range ts {
		cur, err := os.ReadFile(tg.path)
		if err != nil {
			return refuse("cannot read back %s: %v", tg.path, err)
		}
		mine[tg.key] = sum(cur)
		if theirs[tg.key] != mine[tg.key] {
			bad = append(bad, tg.key)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return refuse("NOT identical to the primary's: %s (the two nodes would disagree: do not apply)", strings.Join(bad, ", "))
	}
	if _, err := ask("done"); err != nil {
		fmt.Fprintf(c.Stderr, "note: the primary was not told the pairing is done (%v); its token stays valid until it expires\n", err)
	}
	rec, _ := json.Marshal(joined{Addr: t.Addr, FP: t.FP, At: nowUnix(c), Hashes: mine})
	if err := atomicWrite(c.RP(joinedPath), rec, 0o600); err != nil {
		return refuse("%v", err)
	}
	b.verdict(t)
	detail := fmt.Sprintf("paired with %s: %d file(s) identical (sha256 compared)", t.Addr, len(ts))
	st := stOK
	if len(done) > 0 {
		st = stChanged
		detail = fmt.Sprintf("paired with %s: wrote %s; %d file(s) identical (sha256 compared)", t.Addr, strings.Join(done, ", "), len(ts))
	}
	return result{state: st, detail: detail}
}

func flagName(f string) string {
	if f == "rotate" {
		return "rotate-ha-secret"
	}
	return f
}

// verdict checks the link to the primary and shows the HA state, once the files are in place.
func (b *boot) verdict(t Token) {
	c := b.c
	r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ping", "-c1", "-W1", t.Addr}})
	if r.Err != nil {
		c.Printf("  note: the HA link does not answer yet: %s is not reachable from here (cabling, the ha: address, or the interface is not up before the takeover)\n", t.Addr)
	} else {
		c.Printf("  the HA link answers: %s is reachable\n", t.Addr)
	}
	if managed, _ := host.Managed(c); managed {
		if err := ha.Status(c, b.m); err != nil {
			c.Printf("  note: dmzctl ha status: %v\n", err)
		}
	} else {
		c.Println("  VRRP and conntrackd are not running yet: after the takeover and the first apply, `dmzctl ha status` shows the pair")
	}
}

// installBundle checks a bundle against this node's model and writes what is missing: the HA secret, the sync key, the tunnel keys and every
// common secret file this node's document (doc) names (R-SEC-47), compared before anything is written (a conflict writes nothing unless the
// matching replace flag is given). It returns every target and what it wrote; a common secret the primary does not have is reported in that
// list and not written.
func (b *boot) installBundle(bd bundle, doc any) ([]target, []string, error) {
	c, m := b.c, b.m
	if bd.Vrid != m.Ha.Vrid || bd.VIP != m.Ha.VipLan.String() {
		return nil, nil, fmt.Errorf("the primary's vrid/vip.lan (%d, %s) differ from this node's (%d, %s)", bd.Vrid, bd.VIP, m.Ha.Vrid, m.Ha.VipLan)
	}
	if len(bd.Missing) > 0 {
		return nil, nil, fmt.Errorf("the primary has no key yet for tunnel(s) %s: let its bootstrap finish (the first apply makes them), then pair", strings.Join(bd.Missing, ", "))
	}
	have := map[string]bTunnel{}
	for _, tn := range bd.Tunnels {
		have[tn.Name] = tn
	}
	var ts []target
	sec, err := base64.StdEncoding.DecodeString(bd.Secret)
	if err != nil || vrrpValid(strings.TrimSpace(string(sec))) != nil {
		return nil, nil, fmt.Errorf("the primary's HA secret is not 1 to 8 characters")
	}
	ts = append(ts, target{key: "secret", label: "HA secret", path: c.RP(m.Ha.SecretFile), mode: 0o600, data: []byte(strings.TrimSpace(string(sec)) + "\n"), flag: "rotate", secretDir: true})
	if m.Ha.SyncKeyFile != "" {
		sk, err := base64.StdEncoding.DecodeString(bd.Sync)
		if err != nil || syncValid(strings.TrimSpace(string(sk))) != nil {
			return nil, nil, fmt.Errorf("the primary sent no usable HA sync key (this node's config names a sync key)")
		}
		ts = append(ts, target{key: "sync", label: "HA sync key", path: c.RP(m.Ha.SyncKeyFile), mode: 0o600, data: []byte(strings.TrimSpace(string(sk)) + "\n"), flag: "rotate", secretDir: true})
	}
	names := map[string]bool{}
	for _, tn := range m.Tunnels() {
		names[tn.Name] = true
		pk, ok := have[tn.Name]
		if !ok {
			return nil, nil, fmt.Errorf("tunnel %s is in this node's config but not on the primary: the two configurations differ", tn.Name)
		}
		kd := c.RP(tn.KeyDir())
		ts = append(ts, target{key: "tunnel/" + tn.Name + "/private", label: "key of tunnel " + tn.Name, path: filepath.Join(kd, "private.key"), mode: 0o600, data: []byte(pk.Private + "\n"), flag: "replace-keys"},
			target{key: "tunnel/" + tn.Name + "/public", label: "public key of tunnel " + tn.Name, path: filepath.Join(kd, "public.key"), mode: 0o644, data: []byte(pk.Public + "\n"), flag: "replace-keys"})
	}
	for n := range have {
		if !names[n] {
			return nil, nil, fmt.Errorf("tunnel %s is on the primary but not in this node's config: the two configurations differ", n)
		}
	}
	// R-SEC-47: the common secrets, each in the directory of its kind (R-SEC-41)
	sent := map[string]string{}
	for _, f := range bd.Files {
		sent[f.Path] = f.Data
	}
	var absent []string
	for _, r := range commonRefs(doc) {
		if why := secretfiles.Confine(r.Pattern, r.Path); why != "" {
			return nil, nil, fmt.Errorf("%s %s %s", r.Key, r.Path, why)
		}
		enc, ok := sent[r.Path]
		if !ok {
			absent = append(absent, r.Key+" ("+r.Path+")")
			continue
		}
		v, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || strings.TrimSpace(string(v)) == "" {
			return nil, nil, fmt.Errorf("the primary sent an unusable %s (%s)", r.Key, r.Path)
		}
		ts = append(ts, target{key: "file/" + r.Path, label: r.Key + " (" + r.Path + ")", path: c.RP(r.Path), mode: 0o600, data: []byte(strings.TrimSpace(string(v)) + "\n"),
			flag: "replace-keys", secretDir: true})
	}
	// R-API-18 (Q-SEC-6): the pair CA, a common secret (R-SEC-47) in the HA key directory: the key 0600, the certificate 0644
	if bd.CAKey != "" || bd.CACert != "" {
		cp, err1 := base64.StdEncoding.DecodeString(bd.CACert)
		kp, err2 := base64.StdEncoding.DecodeString(bd.CAKey)
		if err1 != nil || err2 != nil {
			return nil, nil, errors.New("the primary sent an unusable pair CA")
		}
		if _, err := pairca.Parse(cp, kp); err != nil {
			return nil, nil, fmt.Errorf("the primary sent an unusable pair CA: %v", err)
		}
		ts = append(ts, target{key: "ca/key", label: "pair CA key", path: c.RP(pairca.CAKeyFile), mode: 0o600, data: []byte(strings.TrimSpace(string(kp)) + "\n"),
			flag: "replace-keys", secretDir: true},
			target{key: "ca/cert", label: "pair CA certificate", path: c.RP(pairca.CACertFile), mode: 0o644, data: []byte(strings.TrimSpace(string(cp)) + "\n"),
				flag: "replace-keys", secretDir: true})
	}
	// compare before writing anything: a conflict stops the whole pull
	var writes []target
	for _, tg := range ts {
		cur, err := os.ReadFile(tg.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			writes = append(writes, tg)
		case err != nil:
			return nil, nil, fmt.Errorf("%v", err)
		case sum(cur) == sum(tg.data):
		case !b.a.Bool(tg.flag):
			return nil, nil, fmt.Errorf("%s (%s) differs from the primary's and is not replaced. If this node's is the mistake, run again with --%s (the old file is backed up first)", tg.label, tg.path, flagName(tg.flag))
		default:
			writes = append(writes, tg)
		}
	}
	var done []string
	for _, tg := range writes {
		bk, err := backup(c, tg.path)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot back up %s: %v", tg.path, err)
		}
		if strings.HasPrefix(tg.key, "tunnel") { // /etc/dmz/wg and /etc/dmz/wg/<tunnel>: 0700, as the apply makes them (R-APPLY-35)
			if err := ensureDir(filepath.Dir(filepath.Dir(tg.path)), 0o700); err != nil || ensureDir(filepath.Dir(tg.path), 0o700) != nil {
				return nil, nil, fmt.Errorf("cannot create %s", filepath.Dir(tg.path))
			}
		} else if tg.secretDir { // R-SEC-41: the directory of its kind (0700; /etc/dmz/ha 0750 group systemd-network, report-80)
			if err := secretfiles.PrepareDir(filepath.Dir(tg.path)); err != nil {
				return nil, nil, fmt.Errorf("%v", err)
			}
		} else if err := ensureDir(filepath.Dir(tg.path), 0o755); err != nil {
			return nil, nil, fmt.Errorf("%v", err)
		}
		if err := atomicWrite(tg.path, tg.data, tg.mode); err != nil {
			return nil, nil, fmt.Errorf("cannot write %s: %v", tg.path, err)
		}
		d := tg.label
		if bk != "" {
			d += " (old one in " + bk + ")"
		}
		done = append(done, d)
	}
	for _, a := range absent {
		done = append(done, "NOT carried, the primary has none: "+a+" (supply it on both nodes with dmzctl secret set)")
	}
	return ts, done, nil
}

// primaryLink is the join's session with the primary: a command line run there, as root when sudo is true.
type primaryLink interface {
	Run(ctx context.Context, cmdline string, stdin []byte, sudo bool) (stdout, stderr string, err error)
	Close()
}

// dialPrimary opens the admin's ssh session to the primary with the host key the token pinned, and finds how the login becomes root. Tests replace it.
var dialPrimary = func(b *boot, login, dest, key string) (primaryLink, error) {
	s, err := hassh.OpenPinned(b.c, login, dest, key, "dmz-join-", b.a.Str("ssh-identity"))
	if err != nil {
		return nil, err
	}
	if err := s.BecomeRoot(b.c, "the primary "+dest); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// joinLogin is the account the join logs in as: --ssh-user, else the account that ran sudo, else root (a root shell on the console).
func joinLogin(c *cli.Ctx, flag string) string {
	if flag != "" {
		return flag
	}
	if u := c.Env("SUDO_USER"); u != "" && u != "root" {
		return u
	}
	return "root"
}
