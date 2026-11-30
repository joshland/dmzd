// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// The entry points of `dmzctl ha add` (R-CLI-79, docs/contracts/ha-add.md): the same secrets, bundle and join record as `bootstrap --join`, handed
// over inside the admin's ssh session instead of pulled with a token.

// EnsurePrimarySecrets makes the HA secret and the sync key on the primary when they are missing; present and sound ones are kept. Nothing secret is
// printed or returned.
func EnsurePrimarySecrets(c *cli.Ctx, m *model.Model) (string, error) {
	if m.Ha == nil || !m.Ha.IsPrimary() {
		return "", errors.New("the HA secrets are made on the primary of a pair")
	}
	b := &boot{c: c, a: &cli.Args{}, m: m, role: "primary"}
	r := b.primarySecrets(true)
	if r.state == stRefused {
		return "", errors.New(r.detail)
	}
	return r.detail, nil
}

// PrimaryBundle is the primary's bundle (v1, the secrets base64) as JSON and the sha256 of each file in the form the secondary stores it. sdoc is the
// secondary's document: every common secret file it names is carried (R-SEC-47).
func PrimaryBundle(c *cli.Ctx, m *model.Model, sdoc any) ([]byte, map[string]string, error) {
	if m.Ha == nil || !m.Ha.IsPrimary() {
		return nil, nil, errors.New("the bundle is the primary's")
	}
	bd, files, err := collectBundle(c, m, sdoc)
	if err != nil {
		return nil, nil, err
	}
	if len(bd.Missing) > 0 {
		return nil, nil, fmt.Errorf("the primary has no key yet for tunnel(s) %v: its first apply makes them", bd.Missing)
	}
	raw, err := json.Marshal(bd)
	if err != nil {
		return nil, nil, err
	}
	h := map[string]string{}
	for k, v := range files {
		h[k] = sum([]byte(v + "\n"))
	}
	return raw, h, nil
}

// ReceiveBundle writes a bundle on the secondary (nothing that differs is replaced), checks every file against want (the primary's hashes) and
// writes the join record, so `bootstrap` and `doctor` see a completed join. doc is the secondary's document (its common secrets, R-SEC-47); from
// names the primary in the record.
func ReceiveBundle(c *cli.Ctx, m *model.Model, doc any, raw []byte, want map[string]string, from string) ([]string, error) {
	if m.Ha == nil || m.Ha.IsPrimary() {
		return nil, errors.New("the bundle is received by the secondary of a pair")
	}
	var bd bundle
	if json.Unmarshal(raw, &bd) != nil || bd.V != 1 {
		return nil, errors.New("the primary sent a bundle this dmzctl cannot read (different versions?)")
	}
	b := &boot{c: c, a: &cli.Args{}, m: m, role: "secondary"}
	ts, done, err := b.installBundle(bd, doc)
	if err != nil {
		return nil, err
	}
	mine := map[string]string{}
	for _, tg := range ts {
		cur, err := os.ReadFile(tg.path)
		if err != nil {
			return nil, fmt.Errorf("cannot read back %s: %v", tg.path, err)
		}
		mine[tg.key] = sum(cur)
		if want[tg.key] != mine[tg.key] {
			return nil, fmt.Errorf("%s is NOT identical to the primary's (the two nodes would disagree)", tg.label)
		}
	}
	if err := ensureDir(filepath.Dir(c.RP(stateDir)), 0o755); err != nil {
		return nil, err
	}
	if err := ensureDir(c.RP(stateDir), 0o700); err != nil {
		return nil, err
	}
	rec, _ := json.Marshal(joined{Addr: from, FP: "ha-add", At: nowUnix(c), Hashes: mine})
	if err := atomicWrite(c.RP(joinedPath), rec, 0o600); err != nil {
		return nil, err
	}
	return done, nil
}
