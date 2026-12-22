// SPDX-License-Identifier: GPL-2.0-only

// Package paths holds the file system locations of spec 16 (dmz/paths.py). A root, when not empty, prefixes every path for tests and dry runs (RP takes it as a value).
package paths

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	Config          = "/etc/dmz/gateway.yml"
	DmzDir          = "/etc/dmz"
	WgDir           = "/etc/dmz/wg"       // <tunnel>/private.key (0600), public.key
	VPNStateDir     = "/etc/dmz/vpn"      // rendered per-namespace state: <ns>.json, <ns>.nft
	StateDir        = "/var/lib/dmz"      // run-time state the formula keeps
	AcmeDir         = "/var/lib/dmz/acme" // Let's Encrypt (R-ACME-6): account.key (0600), <name>/fullchain.pem (0644), <name>/privkey.pem (0600)
	RequestsDir     = "/var/lib/dmz/vpn/requests"
	LibDir          = "/usr/lib/dmz"             // installed package root
	NftFile         = "/etc/dmz/nftables.nft"    // rendered main-namespace ruleset
	NftHold         = "/etc/dmz/nftables.hold"   // the fail-closed ruleset that is loaded first
	NftConf         = "/etc/nftables.conf"       // loaded by nftables.service; includes NftFile
	ExpiryFile      = "/var/lib/dmz/expiry.json" // the pending expiries of runtime switches (R-CLI-38)
	KeaSocket       = "/run/kea/kea4-ctrl-socket"
	DNSLogNamespace = "dmz-dns"

	// The lease-names daemon (R-DNSN-7)
	LeasedJSON     = "/etc/dmz/leased.json"                 // the zone table, rendered
	DNSLeasesFile  = "/etc/dmz/dns-leases.lua"              // the names dnsdist merges
	DNSNamesSocket = "/run/dmz/dnsnames.sock"               // intake of the Kea hook and the control commands of dmzctl dns
	DNSNamesLedger = "/var/lib/dmz/dns-names.jsonl"         // the durable ledger
	DNSClientFile  = "/etc/dmz/dns-client.lua"              // dnsdist console settings, used for the reload
	KeaHookBinary  = "/usr/share/kea/scripts/kea-leaselink" // the Zig hook Kea's run_script starts directly (R-DNSN-13): installed by the package, never rendered

	RunDir         = "/run/dmz"                           // tmpfs directory of the HA flags
	EmergencyFile  = "/run/dmz/emergency.json"            // the open emergency listener (R-CLI-58): its state, never the token
	ConntrackdConf = "/etc/conntrackd/conntrackd.conf"    // rendered by the conntrackd renderer, read by the guard and the notify script
	ConntrackdRole = "/usr/lib/dmz/ha/conntrackd-role.sh" // conntrackd's start-time role step (R-HA-35): its drop-in and `dmzctl ha resync` run it

	// HA runtime flags (tmpfs)
	HASyncHold         = "/var/lib/dmz/ha-sync-hold.json"  // the operator's "sync off" switch for this node (Q-HA-12)
	HASyncBlockSeen    = "/var/lib/dmz/ha-sync-block.json" // when each category of sync.block was first seen (R-HA-57, AL-HA-32)
	HASyncLast         = "/var/lib/dmz/ha-sync.json"       // the last push, pull and key sync: when, ok or the failure with its cause and fix (Q-HA-12)
	KeaLeasesCSV       = "/var/lib/kea/kea-leases4.csv"    // Kea's memfile lease database: the names daemon watches it (Q-DNS-6)
	HAHistoryFile      = "/run/dmz/ha.history"             // one JSON line per VRRP role change, written by notify.sh (R-HA-29)
	HAStateFile        = "/run/dmz/ha.state"               // MASTER|BACKUP|FAULT, written by the keepalived notify script
	HALogFile          = "/run/dmz/keepalived.log"         // keepalived's console log and the HA scripts' lines, off the journal (R-HA-56, Q-HA-53)
	HALogPos           = "/run/dmz/keepalived.log.pos"     // how far dmzd has copied HALogFile into the journal (R-HA-56)
	HASliceStatePrefix = "/run/dmz/ha.slice."              // split-ha (R-SPLIT-4): plus the slice name, MASTER|BACKUP|FAULT|STOP, written by the notify script
	ApplyLockFile      = "/run/dmz/apply.lock"             // the apply lock (R-APPLY-54); the HA guard only looks whether it is held (Q-HA-46)
	// R-SEC-48, R-WEB-73 (Q-WEB-11): the provisioning window and the webbs unit's apply token, its own token file, its secret and its listener
	ProvisionState     = "/var/lib/dmz/provision.json"
	ProvisionTokens    = "/var/lib/dmz/provision-tokens.json"
	ProvisionWebbsCred = "/run/dmz/provision-webbs.token"
	ProvisionAPIListen = "127.0.0.1:8443"
	HAMaintFile        = "/run/dmz/ha.maint" // keepalived track_file; 0 = normal, 1 = demote this node
	// HA with a shared WAN port
	HAHoldFile    = "/run/dmz/ha.hold"             // track_file owned by dmz-ha-guard: 1 = this node stays in FAULT
	HAWanFile     = "/run/dmz/ha.wan"              // track_file owned by dmz-ha-guard in a VIP pair: 1 = the WAN gateway is not trusted up (damped), 0 = trusted (R-HA-25)
	HAGuardFile   = "/run/dmz/ha.guard"            // the guard's status, JSON
	JournalMarker = "/etc/dmz/journal.on"          // switches the operations journal on (R-LOG-12); every dmzctl looks for it, so the pin list names it (R-HA-58)
	JournalSpool  = "/run/dmz/journal-spool.jsonl" // the failover's journal lines, moved to the disk journal later (R-LOG-12, Q-HA-57)
	HAPinList     = "/etc/dmz/ha-pin.list"         // every file a VRRP transition runs, rendered; the guard keeps them in memory (R-HA-58)
	HAPinFile     = "/run/dmz/ha.pin"              // what the guard holds in memory and what it could not (R-HA-58, AL-HA-33), JSON
	HAKeyMismatch = "/run/dmz/ha.keymismatch"      // the peer is heard with another heartbeat key: when and on which paths (Q-HA-54, AL-HA-34), JSON
	// HAScriptPATH is the PATH keepalived and the scripts it runs have (R-HA-7's drop-in): the guard looks the scripts' programs up in it as the
	// shell does, and keeps every miss before the hit cached (R-HA-58)
	HAScriptPATH   = "/usr/sbin:/usr/bin:/sbin:/bin"
	HAGuardSocket  = "/run/dmz/ha-guard.sock" // local control socket of the guard
	HAGarpFile     = "/run/dmz/ha.garp"
	HAPivotFile    = "/run/dmz/ha.pivot"
	HAAckFile      = "/run/dmz/ha.ack"
	HATakebackFile = "/var/lib/dmz/ha-takeback.json"
	HARoleRateFile = "/var/lib/dmz/ha-rolerate.json" // the role-change limiter's counter (R-HA-30); survives a restart
	HALeaseEnv     = "/var/lib/dmz/wan-lease.env"
	// The HA pair key and pin (Q-HA-10)
	HAPairKey      = "/var/lib/dmz/ha/pair.key"  // this node's X25519 private key for the pair, 0600
	HAPeerPin      = "/var/lib/dmz/ha/peer.json" // the pinned peer public key, written by `dmzctl ha pair`
	HAPairLog      = "/var/lib/dmz/ha/pair.log"  // one line per pair and re-pair
	HASealFile     = "/var/lib/dmz/ha/seal.json" // this node's seal on the pair's secrets (R-HA-52): on disk, 0600, survives a reboot
	HAHeldFile     = "/var/lib/dmz/ha/hold"      // the persistent hold (R-HA-59): 1 = no shared address on this node; on disk, survives a reboot
	DhcpcdBin      = "/usr/bin/dhcpcd"
	DhcpcdConf     = "/etc/dmz/dhcpcd-wan.conf"
	DhcpcdLeaseDir = "/var/lib/dhcpcd"
	BirdVPNInclude = "/etc/bird/dmz-vpn.conf"
	ToolsBin       = "/usr/bin"

	// WAN shaping (F-1, Q-NET-5; R-NET-12)
	ShapingScript    = "/usr/lib/dmz/shaping.sh"                                  // up | down | role STATE | reapply, rendered with wan.shaping
	KeaOverlayDropin = "/etc/systemd/system/kea-dhcp4.service.d/dmz-overlay.conf" // Kea waits for the inner address of wgha0 (R-SW-43, report-13); removed before Kea restarts when the document no longer renders it (report-14)
	ShapingSeen      = "/var/lib/dmz/shaping-seen.json"                           // the passive peak of the WAN counters (R-CLI-50)
)

// RP is the real path: path below root when root is not "". The caller (a main or entry point) reads DMZ_ROOT and passes it down (A-7).
func RP(root, path string) string {
	if root != "" {
		return filepath.Join(root, strings.TrimLeft(path, "/"))
	}
	return path
}

// ConfigPath is the configuration file: config (DMZ_CONFIG, read by the caller) when set, else Config below root.
func ConfigPath(root, config string) string {
	if config != "" {
		return config
	}
	// R-CFG-58: with the split layout in force (a node.yml beside it) the configuration is the dmzd.yml of the same directory; config.Load merges the pair
	if _, err := os.Stat(RP(root, "/etc/dmz/node.yml")); err == nil {
		return RP(root, "/etc/dmz/dmzd.yml")
	}
	return RP(root, Config)
}
