// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// ErrNoHA is a config without HA; ErrNoSyncKey a pair without ha.sync_key_file.
var (
	ErrNoHA      = errors.New("ha is not configured")
	ErrNoSyncKey = errors.New("ha.sync_key_file is not configured: bootstrap the pair (dmzctl bootstrap) and name the key")
)

// BuildConfig is what the guard reads from the model (11.3, R-SW-22): the settings, the addresses, the names, the sync port and the DHCP flag. It
// also returns the logical path of the sync key file. The guard runs in every HA pair (Q-HA-18, R-HA-33): a VIP pair has no takeback (keepalived's
// preempt and the guard's verdict decide, Mode "manual"), no witness and no shared-WAN settings.
func BuildConfig(m *model.Model) (ha.Config, string, error) {
	if m.Ha == nil {
		return ha.Config{}, "", ErrNoHA
	}
	if m.Ha.SyncKeyFile == "" {
		return ha.Config{}, "", ErrNoSyncKey
	}
	cfg := ha.Config{
		Settings: ha.Settings{Role: m.Ha.Role, Mode: "manual"}, HAPeer: m.Ha.Peer.String(), LANName: m.Lan0().Name, WANName: m.Wan.Name, NoLease: m.Ha.Shared == nil,
		SyncPort: int(m.Ha.SyncPort), HasDHCP: len(m.DhcpLans()) > 0,
	}
	if m.Ha.PeerLanAddr.IsValid() {
		cfg.PeerLAN = m.Ha.PeerLanAddr.String()
	}
	if m.Ha.Link.Addr != nil {
		cfg.HAAddr = m.Ha.Link.Addr.Addr.String()
	}
	if sh := m.Ha.Shared; sh != nil {
		cfg.Settings = ha.Settings{
			Role: m.Ha.Role, Witness: sh.Witness != nil, Mode: sh.TakebackMode, Delay: int(sh.TakebackDelay),
			Max: int(sh.TakebackMax), Period: int(sh.TakebackPeriod),
		}
		if sh.TakebackWindow != nil {
			cfg.Window = *sh.TakebackWindow
		}
		cfg.PeerLAN = sh.PeerLan.String()
		cfg.Underlay, cfg.LinkFitness = sh.Underlay, true // R-HA-41: a shared-WAN pair counts its three links
		if sh.Witness != nil {
			cfg.Witness = sh.Witness.String()
		}
	}
	cfg.KeaNative = !m.Ha.Overlay.Active() // R-SW-43: Kea HA is on the overlay only once it is active; before, the native path cannot be cut by an overlay outage
	if m.Ha.Overlay != nil {               // Q-HA-9: the overlay's inner peer address, observed once wgha0 exists (R-HA-25 class overlay)
		cfg.OverlayPeer, cfg.OverlayIface = m.Ha.Overlay.Peer.String(), m.Ha.Overlay.Iface
	}
	if m.Ha.Shared == nil && m.Wan.Mode == "gateway" && m.Wan.Gateway != nil { // keepalived's own gateway ping moves into the guard (R-HA-25 class wan)
		cfg.WANGateway = m.Wan.Gateway.String()
		cfg.WANFall = int(m.Ha.WanFall()) // Q-HA-34
	}
	if d := m.Ha.Damping; d != nil { // R-HA-25 rule 5, R-HA-30: ha.damping, validated against damp.Params.Validate
		cfg.Damping = &ha.DampConfig{Classes: d.Classes, Limiter: d.Limiter}
	}
	return cfg, m.Ha.SyncKeyFile, nil
}

// LoadConfig reads the gateway.yml at paths.ConfigPath(root, cfgFile) (the entry point read DMZ_ROOT and DMZ_CONFIG) and builds the model.
func LoadConfig(root, cfgFile string) (*model.Model, error) {
	doc, err := config.Load(paths.ConfigPath(root, cfgFile))
	if err != nil {
		return nil, err
	}
	m, err := model.Resolve(doc)
	if err != nil {
		return nil, err
	}
	hooverlay.Attach(m, func(p string) string { return paths.RP(root, p) }) // the pin decides whether Kea HA is on the overlay (R-SW-43)
	return m, nil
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
