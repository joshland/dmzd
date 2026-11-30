// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
)

// dmz_sync_status (R-AI-10): the HA sync state of the box, read only, from GET /v1/status (the `ha` block) and GET /v1/sync/status (the drift), both
// read scope, so the plan token reads them. There is no push tool: the push is `dmzctl ha sync push` on the primary (R-CLI-87), run by the user.

var syncTool = &tool{
	Name: "dmz_sync_status",
	Description: "The HA configuration sync of the box, over dmzd's API (plan token). Read only: it never pushes, applies or changes anything. " +
		"Returns whether HA is on; this node's ha.role and VRRP state (MASTER is the active node, BACKUP the standby); the sync switch (on, or off with who, when and why); " +
		"the last push and key sync (ok or failed, when, the cause and the message that says what to do); whether the peer's API answers; and the drift: in_sync, " +
		"which shared sections (firewall, vpn, dns, monitor, performance) differ, the zone keys that differ (zone_diff), both builds and a pair protocol skew. " +
		"How to read it: drift means the two nodes' shared configuration differs. The fix is to correct the configuration on the primary (the MASTER, reached on the VIP) " +
		"and have the user run `sudo dmzctl ha sync push` there. Never suggest editing the standby (BACKUP) node. Sync switched off means the difference is intended " +
		"(a stepped migration or an A/B test): say so, do not call it a fault. While the builds differ (a rolling upgrade) the drift alarm is held back.",
	Schema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
	run:    runSyncStatus,
}

func init() { allTools = append(allTools, syncTool) }

// syncReport is the tool's answer.
type syncReport struct {
	HA        bool                  `json:"ha"`
	Version   string                `json:"dmzd_version,omitempty"`
	Role      string                `json:"role,omitempty"`
	VRRPState string                `json:"vrrp_state,omitempty"`
	Sync      *syncSwitch           `json:"sync,omitempty"`
	Last      map[string]syncResult `json:"last,omitempty"`
	Peer      *peerState            `json:"peer,omitempty"`
	Drift     *driftState           `json:"drift,omitempty"`
	Reading   []string              `json:"reading"`
}

type syncSwitch struct {
	On     bool       `json:"on"`
	Reason string     `json:"reason,omitempty"`
	By     string     `json:"by,omitempty"`
	Since  *time.Time `json:"since,omitempty"`
}

type syncResult struct {
	OK      bool      `json:"ok"`
	At      time.Time `json:"at"`
	Cause   string    `json:"cause,omitempty"`
	Message string    `json:"message,omitempty"`
}

type peerState struct {
	Configured bool   `json:"configured"`
	Reachable  bool   `json:"reachable"`
	Error      string `json:"error,omitempty"`
}

type driftState struct {
	InSync           bool                         `json:"in_sync"`
	SectionsDiffer   []string                     `json:"sections_differ"`
	Sections         map[string]map[string]string `json:"sections,omitempty"`  // name: local and peer digest
	ZoneDiff         []map[string]string          `json:"zone_diff,omitempty"` // zone, setting (the API's "key", renamed: Redact hides a value after a "key"), a, b
	DmzdVersion      string                       `json:"dmzd_version,omitempty"`
	PeerDmzdVersion  string                       `json:"peer_dmzd_version,omitempty"`
	PairProtocol     int                          `json:"pair_protocol"`
	PeerPairProtocol int                          `json:"peer_pair_protocol"`
	BuildsDiffer     bool                         `json:"builds_differ"`
	Skew             string                       `json:"skew,omitempty"`
}

func runSyncStatus(s *Server, ctx context.Context, _ json.RawMessage) (string, error) {
	b, err := s.api(ctx, http.MethodGet, "/v1/status", "", nil, false)
	if err != nil {
		return "", err
	}
	var st struct {
		Version string `json:"version"`
		HA      *struct {
			Role  string `json:"role"`
			State string `json:"state"`
			Sync  struct {
				Off    bool      `json:"off"`
				Reason string    `json:"reason"`
				By     string    `json:"by"`
				Since  time.Time `json:"since"`
			} `json:"sync"`
			Last map[string]struct {
				OK    bool      `json:"ok"`
				At    time.Time `json:"at"`
				Cause string    `json:"cause"`
				Error string    `json:"error"`
			} `json:"last"`
		} `json:"ha"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return "", errors.New("dmzd's status does not parse")
	}
	r := syncReport{Version: st.Version}
	if st.HA == nil {
		r.Reading = []string{"HA is not configured on this node (or dmzd is older than 2.0.37 and does not report it): there is no peer and nothing to sync."}
		return jsonText(r)
	}
	r.HA, r.Role, r.VRRPState = true, st.HA.Role, st.HA.State
	r.Sync = &syncSwitch{On: !st.HA.Sync.Off, Reason: st.HA.Sync.Reason, By: st.HA.Sync.By}
	if !st.HA.Sync.Since.IsZero() {
		t := st.HA.Sync.Since
		r.Sync.Since = &t
	}
	for k, v := range st.HA.Last {
		if r.Last == nil {
			r.Last = map[string]syncResult{}
		}
		r.Last[k] = syncResult{OK: v.OK, At: v.At, Cause: v.Cause, Message: v.Error}
	}
	r.Peer = &peerState{Configured: true}
	b, err = s.api(ctx, http.MethodGet, "/v1/sync/status", "", nil, false)
	if err != nil {
		var ae *APIError
		msg := err.Error()
		if errors.As(err, &ae) {
			msg = ae.Msg
		}
		r.Peer.Error = msg
		r.Peer.Configured = !strings.Contains(msg, "no peer is configured")
	} else {
		var ds struct {
			InSync   bool `json:"in_sync"`
			Sections map[string]struct {
				Local string `json:"local"`
				Peer  string `json:"peer"`
				Equal bool   `json:"equal"`
			} `json:"sections"`
			ZoneDiff         []map[string]string `json:"zone_diff"`
			PairProtocol     int                 `json:"pair_protocol"`
			PeerPairProtocol int                 `json:"peer_pair_protocol"`
			DmzdVersion      string              `json:"dmzd_version"`
			PeerDmzdVersion  string              `json:"peer_dmzd_version"`
			Skew             string              `json:"skew"`
		}
		if err := json.Unmarshal(b, &ds); err != nil {
			return "", errors.New("dmzd's sync status does not parse")
		}
		r.Peer.Reachable = true
		d := &driftState{InSync: ds.InSync, SectionsDiffer: []string{}, ZoneDiff: ds.ZoneDiff, DmzdVersion: ds.DmzdVersion, PeerDmzdVersion: ds.PeerDmzdVersion,
			PairProtocol: ds.PairProtocol, PeerPairProtocol: ds.PeerPairProtocol, Skew: ds.Skew,
			BuildsDiffer: ds.DmzdVersion != ds.PeerDmzdVersion || ds.PairProtocol != ds.PeerPairProtocol}
		for n, sd := range ds.Sections {
			if d.Sections == nil {
				d.Sections = map[string]map[string]string{}
			}
			d.Sections[n] = map[string]string{"local": sd.Local, "peer": sd.Peer}
			if !sd.Equal {
				d.SectionsDiffer = append(d.SectionsDiffer, n)
			}
		}
		sort.Strings(d.SectionsDiffer)
		for _, z := range d.ZoneDiff {
			if k, ok := z["key"]; ok {
				z["setting"] = k
				delete(z, "key")
			}
		}
		r.Drift = d
	}
	r.Reading = readSync(&r)
	return jsonText(r)
}

// readSync is the plain reading of a report, for the model to pass on: what the state means and the one right fix.
func readSync(r *syncReport) []string {
	var out []string
	switch r.VRRPState {
	case "MASTER":
		out = append(out, "This node is the active one (MASTER): configuration edits and pushes belong here.")
	case "BACKUP":
		out = append(out, "This node is the standby (BACKUP): do not edit it. Edits and `dmzctl ha sync push` belong on the active node, reached on the VIP.")
	case "":
		out = append(out, "This node has no VRRP state yet (ha.role "+r.Role+").")
	default:
		out = append(out, "This node's VRRP state is "+r.VRRPState+": it is neither serving nor a ready standby; look at `dmzctl ha status`.")
	}
	off := r.Sync != nil && !r.Sync.On
	if off {
		out = append(out, "Sync is switched OFF on this node on purpose ("+orDash(r.Sync.Reason)+", by "+orDash(r.Sync.By)+"): the nodes may differ as intended; `dmzctl ha sync on` ends it.")
	}
	kinds := make([]string, 0, len(r.Last))
	for k := range r.Last {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		if v := r.Last[k]; !v.OK {
			out = append(out, "The last "+k+" failed ("+v.Cause+"): "+v.Message)
		}
	}
	switch {
	case r.Peer != nil && !r.Peer.Configured:
		out = append(out, "The pair's API is not linked (no admin.peer): nothing compares or syncs the nodes. The user links it with `sudo dmzctl ha peer setup` on the primary.")
	case r.Peer != nil && !r.Peer.Reachable:
		out = append(out, "The peer's API does not answer, so the drift is unknown: "+r.Peer.Error)
	case r.Drift != nil && r.Drift.Skew != "":
		out = append(out, "The nodes' pair protocol versions are outside the window ("+r.Drift.Skew+"): sync is refused until the older node is upgraded.")
	case r.Drift != nil && r.Drift.InSync:
		out = append(out, "The shared configuration of both nodes is the same.")
	case r.Drift != nil:
		what := strings.Join(r.Drift.SectionsDiffer, ", ")
		if what == "" {
			what = "the shared zone keys"
		}
		msg := "DRIFT: the nodes differ in " + what + "."
		if r.Drift.BuildsDiffer {
			msg += " The builds differ (a rolling upgrade?), so the drift alarm is held back until they agree."
		}
		if off {
			msg += " Sync is off on purpose, so this may be intended."
		} else {
			msg += " Fix: correct the configuration on the primary (the MASTER), then the user runs `sudo dmzctl ha sync push` there. Never edit the standby to make them equal."
		}
		out = append(out, msg)
	}
	return out
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
