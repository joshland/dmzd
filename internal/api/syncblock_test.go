// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// blockOn makes a node's document schema 2 with the given sync block (R-HA-57).
func blockOn(t *testing.T, path, block string) {
	t.Helper()
	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(b, []byte("schema_version: 2\nsync:\n  block: ["+block+"]\n  reason: stepped migration\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
}

// withPerformance gives both documents a second shared section, so a push can carry one section while another is blocked.
func withPerformance(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		if err := os.WriteFile(p, append(b, []byte("performance:\n  rule_counters: false\n")...), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// R-HA-57: a section the sender blocks is not pushed and does not count as drift; the other sections still go; the push is not a failed attempt.
func TestSyncBlock_RHA57_SenderLeavesItsBlockedSectionOut(t *testing.T) {
	a, _, bCfg := twoNodes(t)
	ctx := context.Background()
	withPerformance(t, a.ConfigPath, bCfg)
	blockOn(t, a.ConfigPath, "firewall")
	edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")

	res, err := a.Push(ctx, 1)
	if err != nil || res.Changed || len(res.Skipped) != 1 || res.Skipped[0] != "firewall" {
		t.Fatalf("only the blocked section differs: nothing to push, firewall skipped; got %+v %v", res, err)
	}
	if got, _ := os.ReadFile(bCfg); strings.Contains(string(got), "wan_to_local: [icmp, ssh]") {
		t.Fatalf("the blocked section travelled:\n%s", got)
	}
	st, err := a.SyncStatus(ctx)
	if err != nil || !st.InSync || st.Sections["firewall"].Equal || st.Sections["firewall"].Blocked != "here" {
		t.Fatalf("a blocked difference is intended, in sync otherwise: %+v %v", st, err)
	}
	if r, _ := ReadSyncResults(a.Root); !r["push"].OK {
		t.Fatalf("the push was recorded as failed: %+v", r["push"])
	}

	// an unblocked section still goes, and the blocked one stays as the peer has it
	edit(t, a.ConfigPath, "rule_counters: false", "rule_counters: true")
	res, err = a.Push(ctx, 1)
	if err != nil || !res.Changed {
		t.Fatalf("push of performance: %+v %v", res, err)
	}
	got, _ := os.ReadFile(bCfg)
	if !strings.Contains(string(got), "rule_counters: true") || strings.Contains(string(got), "wan_to_local: [icmp, ssh]") {
		t.Fatalf("performance must arrive and firewall must not:\n%s", got)
	}
	if strings.Contains(string(got), "sync:") {
		t.Fatalf("the sync section itself travelled:\n%s", got)
	}
}

// R-HA-57: a block on the receiver wins: the sender leaves the section out, and a request that would change it anyway (a sender that predates the
// block) is refused with 409 naming the block; the same text is accepted.
func TestSyncBlock_RHA57_ReceiverRefusesABlockedChange(t *testing.T) {
	a, b, bCfg := twoNodes(t)
	ctx := context.Background()
	blockOn(t, bCfg, "firewall")
	edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")

	res, err := a.Push(ctx, 1)
	if err != nil || res.Changed || len(res.Skipped) != 1 {
		t.Fatalf("the peer blocks firewall: nothing to push; got %+v %v", res, err)
	}
	if got, _ := os.ReadFile(bCfg); strings.Contains(string(got), "wan_to_local: [icmp, ssh]") {
		t.Fatalf("the peer's blocked section was changed:\n%s", got)
	}
	st, _ := a.SyncStatus(ctx)
	if st.Sections["firewall"].Blocked != "peer" || !st.InSync {
		t.Fatalf("status: %+v", st)
	}

	mine, _ := os.ReadFile(a.ConfigPath)
	sec, _ := SharedSectionsOf(mine)
	var be *SyncBlockedError
	if _, err := b.SyncPlan(ctx, SyncRequest{Sections: sec}); !errors.As(err, &be) || !strings.Contains(err.Error(), "stepped migration") {
		t.Fatalf("a request that changes a blocked section: %v", err)
	}
	code, out := call(t, Handler(b), "POST", "/v1/sync/plan", `{"sections":{"firewall":"wan_to_local: [icmp, ssh]\n"}}`)
	if code != http.StatusConflict || out["sync_blocked"] == nil {
		t.Fatalf("the peer's answer: %d %v", code, out)
	}
	theirs, _ := os.ReadFile(bCfg)
	same, _ := SharedSectionsOf(theirs)
	if _, err := b.SyncPlan(ctx, SyncRequest{Sections: same}); isBlocked(err) {
		t.Fatalf("the receiver's own text must pass: %v", err)
	}
}

// R-HA-57: `all` on either node: nothing is planned, and the refusal is the state, not a failure.
func TestSyncBlock_RHA57_AllOnEitherNode(t *testing.T) {
	for _, side := range []string{"here", "peer"} {
		t.Run(side, func(t *testing.T) {
			a, _, bCfg := twoNodes(t)
			p := a.ConfigPath
			if side == "peer" {
				p = bCfg
			}
			blockOn(t, p, "all")
			edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
			_, err := a.Push(context.Background(), 1)
			var be *SyncBlockedError
			if !errors.As(err, &be) || be.Peer != (side == "peer") {
				t.Fatalf("push: %v", err)
			}
			if r, _ := ReadSyncResults(a.Root); len(r) != 0 {
				t.Fatalf("a block was recorded as an attempt: %+v", r)
			}
		})
	}
}

// R-HA-57: a node that blocks its keys or tokens does not serve them; a node that blocks both pulls nothing and records no failure.
func TestSyncBlock_RHA57_KeysAndTokens(t *testing.T) {
	_, b, bCfg := twoNodes(t)
	blockOn(t, bCfg, "keys, tokens")
	for _, path := range []string{"/v1/keys/tunnels", "/v1/keys/tokens"} {
		code, out := call(t, Handler(b), "GET", path, "")
		if code != http.StatusConflict || !strings.Contains(out["error"].(string), BlockedMarker) {
			t.Errorf("%s: %d %v", path, code, out)
		}
	}
	if _, err := b.PullTunnelKeys(t.Context()); !isBlocked(err) {
		t.Errorf("a pull with both blocked: %v", err)
	}
	if r, _ := ReadSyncResults(b.Root); len(r) != 0 {
		t.Errorf("a block was recorded as an attempt: %+v", r)
	}
}

// R-HA-57: when each blocked category was first seen is kept across runs and forgotten when the block goes.
func TestSyncBlock_RHA57_SinceIsKept(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/var/lib/dmz", 0o755)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := SyncBlockSince(root, SyncBlock{Block: []string{"routing"}}, t0)
	if !s["routing"].Equal(t0) {
		t.Fatalf("first seen: %v", s)
	}
	s = SyncBlockSince(root, SyncBlock{Block: []string{"routing", "firewall"}}, t0.Add(48*time.Hour))
	if !s["routing"].Equal(t0) || !s["firewall"].Equal(t0.Add(48*time.Hour)) {
		t.Fatalf("kept and added: %v", s)
	}
	s = SyncBlockSince(root, SyncBlock{Block: []string{"firewall"}}, t0.Add(72*time.Hour))
	if _, ok := s["routing"]; ok || len(s) != 1 {
		t.Fatalf("routing unblocked must be forgotten: %v", s)
	}
}
