// SPDX-License-Identifier: GPL-2.0-only

// Package pairing checks that the two nodes of a shared-ha pair are really two machines (Q-HA-9). Cloned images share /etc/machine-id, and
// systemd's stable-privacy link-local addresses derive from it, so both nodes would pick the same fe80:: address and fail DAD. The raw machine-id
// never leaves a node: only a salted hash is compared.
package pairing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// SaltLabel prefixes the per-pair salt. The pair has no secret both sides hold before the join, so the salt is this fixed label plus the VRID, which
// both configs and the pairing token carry (a hash of a 128-bit random id needs no secret salt; the salt only stops a hash from being reused across pairs).
const SaltLabel = "dmzd-ha-pair:"

// Salt is the per-pair salt for a VRID.
func Salt(vrid int64) string { return fmt.Sprintf("%s%d", SaltLabel, vrid) }

// MachineIDHash is the SHA-256 hex of salt+machineID (surrounding whitespace of the id is ignored). An empty id gives "": nothing to compare.
func MachineIDHash(machineID, salt string) string {
	id := strings.TrimSpace(machineID)
	if id == "" {
		return ""
	}
	h := sha256.Sum256([]byte(salt + id))
	return hex.EncodeToString(h[:])
}

// PairFacts is what one node tells the other. An empty field means unknown: its check is skipped, never failed.
type PairFacts struct {
	MachineIDHash   string
	HAInterfaceName string
}

// Finding is one problem; every finding is an error.
type Finding struct {
	Code, Message string
}

// CheckPair compares the two nodes. linkLocal is whether the config asks for link-local HA addressing, where Kea needs the same interface name on both
// nodes (docs/design/ha-linklocal-spike.md).
// TODO(Q-HA-9): the caller passes false until the config field ha.link.mode exists.
func CheckPair(local, peer PairFacts, linkLocal bool) []Finding {
	var out []Finding
	if local.MachineIDHash != "" && local.MachineIDHash == peer.MachineIDHash {
		out = append(out, Finding{"machine-id", "both nodes have the same machine-id (a cloned image): their stable-privacy link-local addresses are identical and fail DAD. " +
			"On one node run: rm /etc/machine-id && systemd-machine-id-setup (then reboot), or give the HA interface an explicit EUI-64 address (Q-HA-9)"})
	}
	if linkLocal && local.HAInterfaceName != "" && peer.HAInterfaceName != "" && local.HAInterfaceName != peer.HAInterfaceName {
		out = append(out, Finding{"ha-interface-name", fmt.Sprintf("the HA interface is %q here and %q on the peer: link-local HA needs the same name on both nodes (Q-HA-9)",
			local.HAInterfaceName, peer.HAInterfaceName)})
	}
	return out
}
