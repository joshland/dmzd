// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// peerFailingFirst answers GET /v1/keys/tunnels with 503 for the first n calls, then with the keys; it counts every GET.
func peerFailingFirst(t *testing.T, n int32, keys TunnelKeys) (*PeerClient, *atomic.Int32) {
	t.Helper()
	var gets atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/v1/keys/tunnels" {
			if gets.Add(1) <= n {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(keys)
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	return &PeerClient{BaseURL: srv.URL, Token: "t", CertSHA256: hex.EncodeToString(sum[:])}, &gets
}

// Q-HA-45 (the owner lifted R-HA-21's "no timer"), R-HA-21: the backup pulls at its start and, while the last key pull failed, again after 30 s,
// 60 s, ... up to 10 min; once a pull succeeds it only re-reads the local record every 10 min and calls the peer no more, until a pull fails again.
func TestKeyRetry_QHA45_RetriesWithBackoffWhileTheLastPullFailed(t *testing.T) {
	s, _ := haNode(t, "node-b.yml")
	pc, gets := peerFailingFirst(t, 2, TunnelKeys{Tunnels: []TunnelKey{{Name: "s2s-a", Namespace: "remote", Private: keyA, Public: keyB}}})
	s.PeerOverride = pc
	var waits []time.Duration
	var getsAt []int32
	sleep := func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		getsAt = append(getsAt, gets.Load())
		return len(waits) < 5
	}
	s.RunKeyPulls(t.Context(), sleep)
	want := []time.Duration{30 * time.Second, 60 * time.Second, 10 * time.Minute, 10 * time.Minute, 10 * time.Minute}
	if len(waits) != len(want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits %v, want %v", waits, want)
		}
	}
	if g := gets.Load(); g != 3 {
		t.Fatalf("the peer was asked %d times, want 3 (start, two retries; none once the pull succeeded)", g)
	}
	if res, _ := ReadSyncResults(s.Root); !res["keys"].OK {
		t.Fatalf("the last pull is on record as succeeded: %+v", res["keys"])
	}
	// a failure recorded while the loop watches (a primary's notice that could not be followed, say) is retried after keyRetryMin again
	waits = nil
	before := gets.Load()
	s.RunKeyPulls(t.Context(), func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		if len(waits) == 1 {
			RecordSync(s.Root, "keys", errors.New("connection refused"))
		}
		return len(waits) < 3
	})
	if want := []time.Duration{10 * time.Minute, 30 * time.Second, 10 * time.Minute}; len(waits) != 3 || waits[0] != want[0] || waits[1] != want[1] || waits[2] != want[2] {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	if g := gets.Load() - before; g != 2 {
		t.Fatalf("the peer was asked %d times, want 2 (the start pull and the retry of the new failure)", g)
	}
}

// Q-HA-45: the retry is the backup's only. The primary and a node without HA never call the peer and return at once.
func TestKeyRetry_QHA45_OnlyTheBackupPulls(t *testing.T) {
	p, _ := haNode(t, "node-a.yml")
	pc, gets := peerFailingFirst(t, 0, TunnelKeys{})
	p.PeerOverride = pc
	called := false
	p.RunKeyPulls(t.Context(), func(context.Context, time.Duration) bool { called = true; return false })
	if called || gets.Load() != 0 {
		t.Fatalf("the primary looped (%v) or pulled (%d)", called, gets.Load())
	}
}

// Q-HA-45, R-ALERT-5: the engine raises AL-HA-16 for a failed key pull only while a configured tunnel has no private key on this node.
func TestSyncRule_QHA45_KeysAlertOnlyWhileAKeyIsMissing(t *testing.T) {
	s, root := haNode(t, "node-b.yml")
	RecordSync(root, "keys", errors.New("connection refused"))
	keysAlert := func() bool {
		for _, c := range s.syncRule()(nil, nil) {
			if c.ID == "AL-HA-16" && c.Subject == "keys" {
				return true
			}
		}
		return false
	}
	if !keysAlert() {
		t.Fatal("no key on this node: AL-HA-16 for keys")
	}
	putKeys(t, root, "s2s-a", keyA, keyB)
	putKeys(t, root, "s2s-b", keyB, keyC)
	if keysAlert() {
		t.Fatal("every tunnel has its key: no AL-HA-16 for keys")
	}
}
