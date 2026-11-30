// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"bufio"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// runExport is what `--join` runs on the primary over SSH (Q-CLI-13): `dmzctl bootstrap --export-pairing bundle|hashes|done`, the token's nonce on stdin
// (not on the command line). It answers only while the primary's pairing record is unused and unexpired and the nonce matches; every refusal reads the same,
// so it does not say which part was wrong.
func runExport(c *cli.Ctx, a *cli.Args, mode string) int {
	refuse := func() int { return c.Failf("bootstrap: no valid pairing here (issue a token with `dmzctl bootstrap`)") }
	line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	nonce := strings.TrimSpace(line)
	b := &boot{c: c, a: a, path: c.ConfigPath(a)}
	p, ok := b.loadPairing()
	if !ok || !p.valid(c.Now()) || nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(p.Nonce)) != 1 {
		return refuse()
	}
	m, err := ctlnet.LoadModel(c, a)
	if err != nil || m.Ha == nil || !m.Ha.IsPrimary() {
		return refuse()
	}
	b.m = m
	switch mode {
	case "done":
		p.Used = nowUnix(c)
		raw, _ := json.Marshal(p)
		if err := atomicWrite(c.RP(pairingPath), raw, 0o600); err != nil {
			return c.Fail(err)
		}
		return 0
	case "bundle", "hashes":
	default:
		return c.Failf("--export-pairing is bundle, hashes or done")
	}
	doc, err := cli.LoadConfig(b.path)
	if err != nil {
		return refuse()
	}
	bd, files, err := collectBundle(c, m, doc)
	if err != nil {
		return c.Failf("%v", err)
	}
	enc := json.NewEncoder(c.Stdout)
	if mode == "hashes" {
		// the secondary stores each file as the trimmed content plus a newline: hash that form, so the two sides compare like with like
		h := map[string]string{}
		for k, v := range files {
			h[k] = sum([]byte(v + "\n"))
		}
		_ = enc.Encode(h)
		return 0
	}
	_ = enc.Encode(bd)
	return 0
}

// collectBundle reads the primary's pair secrets: the bundle (secrets base64, as sent) and the trimmed content of each file by key (for the hashes).
// doc is the document whose common secret files are carried (R-SEC-47): the secondary's for `ha add`, the primary's own for `--join` (the two name
// the same files); a file the primary does not have is left out, and the secondary reports it.
func collectBundle(c *cli.Ctx, m *model.Model, doc any) (bundle, map[string]string, error) {
	read := func(path string) (string, bool) {
		raw, err := os.ReadFile(path)
		return strings.TrimSpace(string(raw)), err == nil
	}
	files := map[string]string{} // key -> trimmed content
	if s, ok := read(c.RP(m.Ha.SecretFile)); ok {
		files["secret"] = s
	} else {
		return bundle{}, nil, errors.New("bootstrap: the primary has no HA secret yet")
	}
	if m.Ha.SyncKeyFile != "" {
		if s, ok := read(c.RP(m.Ha.SyncKeyFile)); ok {
			files["sync"] = s
		}
	}
	bd := bundle{V: 1, Vrid: m.Ha.Vrid, VIP: m.Ha.VipLan.String(), Peer: m.Ha.Link.Addr.Addr.String()}
	for _, t := range m.Tunnels() {
		kd := c.RP(t.KeyDir())
		priv, ok1 := read(kd + "/private.key")
		pub, ok2 := read(kd + "/public.key")
		if !ok1 || !ok2 {
			bd.Missing = append(bd.Missing, t.Name)
			continue
		}
		bd.Tunnels = append(bd.Tunnels, bTunnel{Name: t.Name, Private: priv, Public: pub})
		files["tunnel/"+t.Name+"/private"], files["tunnel/"+t.Name+"/public"] = priv, pub
	}
	for _, r := range commonRefs(doc) {
		if v, ok := read(c.RP(r.Path)); ok && v != "" {
			bd.Files = append(bd.Files, bFile{Path: r.Path, Data: base64.StdEncoding.EncodeToString([]byte(v))})
			files["file/"+r.Path] = v
		}
	}
	// R-API-18 (Q-SEC-6): the pair CA, a common secret (R-SEC-47), when the primary has it
	if pairca.Exists(c.Root()) {
		cert, ok1 := read(c.RP(pairca.CACertFile))
		key, ok2 := read(c.RP(pairca.CAKeyFile))
		if ok1 && ok2 {
			if _, err := pairca.Parse([]byte(cert), []byte(key)); err != nil {
				return bundle{}, nil, fmt.Errorf("bootstrap: the primary's pair CA: %v", err)
			}
			bd.CACert, bd.CAKey = base64.StdEncoding.EncodeToString([]byte(cert)), base64.StdEncoding.EncodeToString([]byte(key))
			files["ca/cert"], files["ca/key"] = cert, key
		}
	}
	bd.Secret = base64.StdEncoding.EncodeToString([]byte(files["secret"]))
	if s, ok := files["sync"]; ok {
		bd.Sync = base64.StdEncoding.EncodeToString([]byte(s))
	}
	return bd, files, nil
}
