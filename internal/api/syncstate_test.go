// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// R-HA-18, Q-HA-12: the switch is a file; a missing file is "on"; the message names who, when and why.
func TestSyncHold_QHA12_SwitchRoundTrip(t *testing.T) {
	t.Setenv("DMZ_ROOT", t.TempDir())
	if h, err := ReadSyncHold(); err != nil || h.Off {
		t.Fatalf("a fresh node: %+v %v", h, err)
	}
	if err := SetSyncHold(true, "A/B test of the new pools", "joshua"); err != nil {
		t.Fatal(err)
	}
	h, err := ReadSyncHold()
	if err != nil || !h.Off || h.Reason != "A/B test of the new pools" || h.By != "joshua" || h.Since.IsZero() {
		t.Fatalf("%+v %v", h, err)
	}
	for _, want := range []string{"sync is switched off on this node", "by joshua", "A/B test of the new pools", "dmzctl ha sync on"} {
		if !strings.Contains(h.Message(), want) {
			t.Errorf("the message lacks %q: %s", want, h.Message())
		}
	}
	if err := SetSyncHold(false, "", ""); err != nil {
		t.Fatal(err)
	}
	if h, _ := ReadSyncHold(); h.Off {
		t.Fatal("still off after on")
	}
	if err := SetSyncHold(false, "", ""); err != nil { // on again is not an error
		t.Fatal(err)
	}
}

// Q-HA-12: every failure of a sync gets a cause and a message that says what this node expected, what happened and what to do.
func TestExplainSync_QHA12_Causes(t *testing.T) {
	for _, tc := range []struct{ kind, err, cause, want string }{
		{"push", "the peer is unreachable: dial tcp 10.254.0.2:8443: connect: connection refused", "unreachable", "Nothing was sent"},
		{"push", "the peer's certificate (sha256 ab12) is not the pinned one", "pin", "admin.peer.cert_sha256"},
		{"push", "the peer cannot take these sections: the peer answered 401: unknown token", "token", "token of apply scope"},
		{"push", "the peer cannot take these sections: the peer answered 409: sync is switched off on this node since 2026-11-09 by joshua (A/B)", "off", "the peer has sync switched off"},
		{"push", "sync is switched off on this node since 2026-11-09; `dmzctl ha sync on` switches it back on", "off", "switched off on this node"},
		{"push", "the peer's API did not answer after the apply; asked it to roll back: EOF", "rolled-back", "keeps its old configuration"},
		{"push", "the peer's plan fails: invalid", "refused", "refused or failed it"},
		{"keys", "something odd", "unknown", "pull the tunnel keys from the primary"},
	} {
		cause, msg := ExplainSync(tc.kind, errors.New(tc.err))
		if cause != tc.cause || !strings.Contains(msg, tc.want) || !strings.HasPrefix(msg, "This node could not ") {
			t.Errorf("%q: cause %q (want %q), message %q", tc.err, cause, tc.cause, msg)
		}
	}
}

// Q-HA-12: a node with sync off pushes nothing (no attempt is recorded: the switch is the state, not a failure) and refuses what the peer sends.
func TestSyncSwitch_QHA12_RefusesBothWays(t *testing.T) {
	t.Setenv("DMZ_ROOT", t.TempDir())
	a, b, _ := twoNodes(t)
	if err := SetSyncHold(true, "stepped migration", "joshua"); err != nil {
		t.Fatal(err)
	}
	var off *SyncOffError
	if _, err := a.Push(t.Context(), 0); !errors.As(err, &off) {
		t.Fatalf("a push from a switched-off node: %v", err)
	}
	if r, _ := ReadSyncResults(); len(r) != 0 {
		t.Fatalf("a refusal by the switch was recorded as an attempt: %+v", r)
	}
	if _, err := b.SyncPlan(t.Context(), SyncRequest{}); !errors.As(err, &off) {
		t.Fatalf("a plan from the peer on a switched-off node: %v", err)
	}
	if _, _, err := b.SyncApply(t.Context(), SyncRequest{}); !errors.As(err, &off) {
		t.Fatalf("an apply from the peer on a switched-off node: %v", err)
	}
	code, out := call(t, Handler(b), "POST", "/v1/sync/plan", "{}")
	if code != http.StatusConflict || out["sync_off"] != true || !strings.Contains(out["error"].(string), "stepped migration") {
		t.Fatalf("the peer's answer: %d %v", code, out)
	}
	if _, err := a.PullTunnelKeys(t.Context()); !errors.As(err, &off) {
		t.Fatalf("a key pull on a switched-off node: %v", err)
	}
}

// Q-HA-12: a push that works is recorded as ok; one that cannot reach the peer is recorded with its cause and a clear message.
func TestSyncResult_QHA12_RecordedWithItsCause(t *testing.T) {
	t.Setenv("DMZ_ROOT", t.TempDir())
	a, _, _ := twoNodes(t)
	if _, err := a.Push(t.Context(), 0); err != nil { // both nodes hold the same document: nothing to send, which is a success
		t.Fatal(err)
	}
	if r, _ := ReadSyncResults(); !r["push"].OK || r["push"].At.IsZero() {
		t.Fatalf("a good push: %+v", r["push"])
	}
	dead := httptest.NewTLSServer(http.NotFoundHandler())
	sum := sha256.Sum256(dead.Certificate().Raw)
	a.PeerOverride = &PeerClient{BaseURL: dead.URL, Token: "t", CertSHA256: hex.EncodeToString(sum[:])}
	dead.Close()
	if _, err := a.Push(t.Context(), 0); err == nil {
		t.Fatal("a push to a dead peer worked")
	}
	r, _ := ReadSyncResults()
	if r["push"].OK || r["push"].Cause != "unreachable" || !strings.Contains(r["push"].Error, "Nothing was sent") || r["push"].Detail == "" {
		t.Fatalf("a failed push: %+v", r["push"])
	}
}
