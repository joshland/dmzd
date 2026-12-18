// SPDX-License-Identifier: GPL-2.0-only

// Package ctlnet holds the small helpers the dmzctl groups addr, fw, ha and ipv6 share: loading the validated model (the formula's
// common.model), reading the runtime files below DMZ_ROOT, and removing a key from a loaded config.
package ctlnet

import (
	"errors"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// LoadModel reads and validates the config of the command and resolves it. An invalid config is
// `<path> is invalid:` followed by `  - <error>` lines, as a user error.
func LoadModel(c *cli.Ctx, a *cli.Args) (*model.Model, error) {
	m, err := LoadModelAt(c.ConfigPath(a))
	if err == nil {
		distro.Attach(m, c.RP) // R-APPLY-3: the host's family (unit names)
	}
	return m, err
}

// LoadModelAt is LoadModel for the config at path (a positional FILE, say).
func LoadModelAt(path string) (*model.Model, error) {
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			return nil, cli.Errorf("%s is invalid:\n  - %s", path, strings.Join(ce.Errors, "\n  - "))
		}
		return nil, err
	}
	return m, nil
}

// ReadTrim is the formula's _read: the stripped text of a file below DMZ_ROOT, and whether it could be read.
func ReadTrim(c *cli.Ctx, path string) (string, bool) {
	b, err := os.ReadFile(c.RP(path))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// ReadHAState is the keepalived state (MASTER, BACKUP, FAULT, STOP), upper-cased, or "" when there is none (R-HA-10).
func ReadHAState(c *cli.Ctx) string {
	s, _ := ReadTrim(c, paths.HAStateFile)
	return strings.ToUpper(s)
}

// Errno is the text of an operating-system error as Python's strerror prints it (capitalised); other errors give their own text.
func Errno(err error) string {
	var pe *fs.PathError
	var en syscall.Errno
	if errors.As(err, &en) {
		err = en
	} else if errors.As(err, &pe) {
		err = pe.Err
	}
	s := err.Error()
	if s != "" {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

// Without is a copy of m without the key (the other keys keep their order).
func Without(m *config.Map, key any) *config.Map {
	out := config.NewMap()
	for _, k := range m.Keys() {
		if k == key {
			continue
		}
		v, _ := m.Get(k)
		out.Set(k, v)
	}
	return out
}

// Pop removes the key at path below root, like dict.pop(key, None) down a chain of mappings. A path that does not lead through mappings
// changes nothing.
func Pop(root *config.Map, path ...string) {
	if len(path) == 1 {
		return // a root has no parent to remove it from
	}
	child, ok := root.Get(path[0])
	cm, isMap := child.(*config.Map)
	if !ok || !isMap {
		return
	}
	if len(path) == 2 {
		if _, has := cm.Get(path[1]); has {
			root.Set(path[0], Without(cm, path[1]))
		}
		return
	}
	Pop(cm, path[1:]...)
}

// MapAt returns the mapping at key, or nil when it is absent, null or not a mapping.
func MapAt(m *config.Map, key string) *config.Map {
	if m == nil {
		return nil
	}
	v, _ := m.Get(key)
	r, _ := v.(*config.Map)
	return r
}

// Str is the string value of a loaded scalar, or "" for anything else.
func Str(v any) string {
	s, _ := v.(string)
	return s
}

// LanZone is the `lan:` zone a command edits (R-CLI-106): the mapping form as it is (created when `lan:` is absent and create is true), the one entry
// of a list of one, or the entry of a longer list whose zone name is zone (its name, else its link, else lan0, as the model names a zone). A longer
// list without zone, or a zone that is not there, is refused with the zone names.
func LanZone(cfg *config.Map, zone string, create bool) (*config.Map, error) {
	v, ok := cfg.Get("lan")
	switch l := v.(type) {
	case nil:
		if !ok && create && zone == "" {
			n := config.NewMap()
			cfg.Set("lan", n)
			return n, nil
		}
		return nil, cli.Errorf("lan: there is no LAN zone in the configuration")
	case *config.Map:
		if zone == "" || zone == ZoneName(l) {
			return l, nil
		}
		return nil, cli.Errorf("lan: no zone %q (the one zone is %q)", zone, ZoneName(l))
	case []any:
		var names []string
		var only *config.Map
		for _, e := range l {
			z, isMap := e.(*config.Map)
			if !isMap {
				return nil, cli.Errorf("lan: every entry of the list must be a mapping")
			}
			names = append(names, ZoneName(z))
			if zone != "" && ZoneName(z) == zone {
				return z, nil
			}
			only = z
		}
		if zone == "" && len(l) == 1 {
			return only, nil
		}
		if zone == "" {
			return nil, cli.Errorf("lan: %d zones (%s): name one with --zone", len(l), strings.Join(names, ", "))
		}
		return nil, cli.Errorf("lan: no zone %q (the zones are %s)", zone, strings.Join(names, ", "))
	}
	return nil, cli.Errorf("lan: must be a mapping or a list of zones")
}

// ZoneName is the name the model gives a `lan:` entry: its name, else its link, else lan0.
func ZoneName(z *config.Map) string {
	if n := Str(mget(z, "name")); n != "" {
		return n
	}
	if l := Str(mget(z, "link")); l != "" {
		return l
	}
	return "lan0"
}

func mget(m *config.Map, k string) any { v, _ := m.Get(k); return v }
