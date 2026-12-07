// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"fmt"
	"os"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ctstat"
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
	// Conntrack is the answering node's conntrackd counts (R-HA-36): the asking node compares the standby's external cache with the active node's internal
	// cache. Added without a version bump, as Time: an N-1 node ignores it, and an answer without it (an older peer, or a conntrackd that does not answer)
	// means the counts cannot be compared.
	Conntrack *ConntrackCounts `json:"conntrack,omitempty"`
}

// ConntrackCounts are the two cache sizes of `conntrackd -s` (R-HA-36).
type ConntrackCounts struct {
	Internal int `json:"internal"`
	External int `json:"external"`
	// Kernel is the kernel conntrack table size (Q-HA-47 1B: without an external cache the peer's flows are counted there); absent from a release
	// before it.
	Kernel int `json:"kernel,omitempty"`
}

// Stats is the counts as ctstat reads them.
func (c ConntrackCounts) Stats() ctstat.Stats {
	return ctstat.Stats{Internal: c.Internal, External: c.External, Kernel: c.Kernel}
}

// localConntrack reads this node's conntrackd counts for the pair-facts answer; nil when conntrackd does not answer within 3 s.
func (s *Service) localConntrack() *ConntrackCounts {
	if s.ConntrackStats != nil {
		return s.ConntrackStats()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := apply.OSRunner{}.Run(ctx, apply.Cmd{Argv: []string{"conntrackd", "-C", paths.ConntrackdConf, "-s"}})
	if !r.OK() {
		return nil
	}
	st := ctstat.Parse(r.Stdout)
	return &ConntrackCounts{Internal: st.Internal, External: st.External, Kernel: ctstat.ReadKernel("/")}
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
