// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// ErrNoShared is a config without ha.wan.shared.
var ErrNoShared = errors.New("ha.wan.shared is not configured")

// BuildConfig is what the guard reads from the model (11.3, R-SW-22): the settings, the addresses, the names, the sync port and the DHCP flag. It
// also returns the logical path of the sync key file.
func BuildConfig(m *model.Model) (ha.Config, string, error) {
	if m.Ha == nil || m.Ha.Shared == nil {
		return ha.Config{}, "", ErrNoShared
	}
	sh := m.Ha.Shared
	set := ha.Settings{
		Role: m.Ha.Role, Witness: sh.Witness != nil, Mode: sh.TakebackMode, Delay: int(sh.TakebackDelay),
		Max: int(sh.TakebackMax), Period: int(sh.TakebackPeriod),
	}
	if sh.TakebackWindow != nil {
		set.Window = *sh.TakebackWindow
	}
	cfg := ha.Config{
		Settings: set, HAPeer: m.Ha.Peer.String(), PeerLAN: sh.PeerLan.String(), LANName: m.Lan0().Name, WANName: m.Wan.Name,
		SyncPort: int(sh.SyncPort), HasDHCP: len(m.DhcpLans()) > 0,
	}
	if m.Ha.Link.Addr != nil {
		cfg.HAAddr = m.Ha.Link.Addr.Addr.String()
	}
	if sh.Witness != nil {
		cfg.Witness = sh.Witness.String()
	}
	return cfg, sh.SyncKeyFile, nil
}

// LoadConfig reads the gateway.yml at paths.ConfigPath(root, cfgFile) (the entry point read DMZ_ROOT and DMZ_CONFIG) and builds the model.
func LoadConfig(root, cfgFile string) (*model.Model, error) {
	doc, err := config.Load(paths.ConfigPath(root, cfgFile))
	if err != nil {
		return nil, err
	}
	return model.Resolve(doc)
}

// LoadKey reads the sync key (stripped); a key shorter than ha.MinKey bytes is an error naming the file.
func LoadKey(root, keyFile string) ([]byte, error) {
	key, err := secretfiles.Read(paths.RP(root, keyFile), secretfiles.Policy{}) // R-SEC-16: no symlink, root or the running user, no group or other bits
	if err != nil && !errors.Is(err, os.ErrNotExist) && !strings.HasSuffix(err.Error(), " is empty") {
		return nil, err
	}
	if len(key) < ha.MinKey {
		return nil, fmt.Errorf("%s is missing or shorter than %d bytes", keyFile, ha.MinKey)
	}
	return key, nil
}
