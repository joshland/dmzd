// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"fmt"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// PairFactsJSON is the answer of GET /v1/ha/pair-facts (read scope): the facts `dmzctl doctor` compares between the two nodes of a pair (R-SW-40, Q-HA-9). The machine-id is
// never sent, only its salted hash (the salt is the pair's vrid), so the answer says nothing a stolen read token could use except "the same id".
type PairFactsJSON struct {
	MachineIDHash   string `json:"machine_id_hash,omitempty"`
	HAInterfaceName string `json:"ha_interface,omitempty"`
	PairProtocol    int    `json:"pair_protocol"`          // R-HA-31; absent (0) from a node that predates it
	DmzdVersion     string `json:"dmzd_version,omitempty"` // R-HA-31
	// Time is the answering node's clock when it answered, epoch seconds with the fraction (R-HA-34): the doctor of the asking node subtracts the midpoint of
	// its own request to read the offset of the two clocks. Added without a version bump: a node of the previous release ignores it, and a reader of an
	// answer without it (0) reports that the peer cannot be measured. The channel is the pinned-certificate, token-authenticated API.
	Time float64 `json:"time,omitempty"`
}

// LocalPairFacts are this node's facts for the pair check; a node without HA has none.
func LocalPairFacts(root, configPath string) (pairing.PairFacts, error) {
	m, err := loadModel(configPath)
	if err != nil {
		return pairing.PairFacts{}, err
	}
	if m.Ha == nil {
		return pairing.PairFacts{}, fmt.Errorf("this node has no HA configured")
	}
	raw, _ := os.ReadFile(paths.RP(root, "/etc/machine-id"))
	return pairing.PairFacts{MachineIDHash: pairing.MachineIDHash(string(raw), pairing.Salt(m.Ha.Vrid)), HAInterfaceName: m.Ha.Link.Name}, nil
}
