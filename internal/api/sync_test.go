// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// two nodes: B serves its API over TLS with a token; A pushes its shared sections to B.
func twoNodes(t *testing.T) (a, b *Service, bCfg string) {
	t.Helper()
	a, _ = newService(t)
	var bConf string
	b, bConf = newService(t)
	a.Root = t.TempDir() // one scratch root for both nodes, as DMZ_ROOT was
	b.Root = a.Root
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	secret, _, _ := tk.Create("peer", "apply")
	srv := httptest.NewUnstartedServer(RequireToken(tk, Handler(b)))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	a.PeerOverride = &PeerClient{BaseURL: srv.URL, Token: secret, CertSHA256: hex.EncodeToString(sum[:])}
	return a, b, bConf
}

func edit(t *testing.T, path, from, to string) {
	t.Helper()
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), from) {
		t.Fatalf("%s lacks %q", path, from)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), from, to, 1)), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestPushSharedSections(t *testing.T) {
	a, _, bCfg := twoNodes(t)
	ctx := context.Background()
	edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
	edit(t, a.ConfigPath, "hostname: fw-a", "hostname: node-a") // not shared: must not travel

	st, err := a.SyncStatus(ctx)
	if err != nil || st.InSync {
		t.Fatalf("before the push the nodes differ: %+v %v", st, err)
	}
	res, err := a.Push(ctx, 1)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if !res.Changed {
		t.Error("the push changed nothing")
	}
	got, _ := os.ReadFile(bCfg)
	if !strings.Contains(string(got), "ssh") {
		t.Errorf("the shared section did not arrive:\n%s", got)
	}
	if strings.Contains(string(got), "node-a") || !strings.Contains(string(got), "fw-a") {
		t.Errorf("a per-node value travelled or was lost:\n%s", got)
	}
	if st, err := a.SyncStatus(ctx); err != nil || !st.InSync {
		t.Errorf("after the push the nodes should agree: %+v %v", st, err)
	}
	if res, err := a.Push(ctx, 1); err != nil || res.Changed {
		t.Errorf("a second push has nothing to do: %+v %v", res, err)
	}
}

func TestPushRefusedWithoutThePinnedCertificate(t *testing.T) {
	a, _, _ := twoNodes(t)
	a.PeerOverride.CertSHA256 = strings.Repeat("0", 64)
	if _, err := a.Push(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("a wrong pin must stop the push: %v", err)
	}
}

func TestSyncRefusesAnUnsharedSection(t *testing.T) {
	_, b, _ := twoNodes(t)
	if _, err := b.SyncPlan(context.Background(), SyncRequest{Sections: map[string]string{"wan": "mode: gateway\n"}}); err == nil {
		t.Error("the wan section is per node and must be refused")
	}
}

// TestPush_RHA18_TimeIsShared (report-131): `time` is a shared section: a push carries the primary's time.tz and servers to the peer, and the
// two nodes agree afterwards.
func TestPush_RHA18_TimeIsShared(t *testing.T) {
	a, b, bCfg := twoNodes(t)
	ctx := context.Background()
	for _, p := range []string{a.ConfigPath, b.ConfigPath} {
		edit(t, p, "hostname: fw-a", "schema_version: 2\nhostname: fw-a")
	}
	edit(t, a.ConfigPath, "schema_version: 2\n", "schema_version: 2\ntime:\n  tz: Europe/Berlin\n  servers: [ntp.example.org]\n")
	res, err := a.Push(ctx, 1)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if !res.Changed || len(res.PeerUnknown) > 0 {
		t.Errorf("push: changed %v, peer unknown %v", res.Changed, res.PeerUnknown)
	}
	got, _ := os.ReadFile(bCfg)
	if !strings.Contains(string(got), "tz: Europe/Berlin") || !strings.Contains(string(got), "ntp.example.org") {
		t.Errorf("the time section did not arrive:\n%s", got)
	}
	if st, err := a.SyncStatus(ctx); err != nil || !st.InSync {
		t.Errorf("after the push the nodes should agree: %+v %v", st, err)
	}
}

// TestSync_RHA18_VersionsKeepWhatTheOtherDoesNotKnow (report-131): a request from a sender that predates `known` replaces only the legacy
// sections, so the receiver's time section stays; a peer that predates it is sent and compared on the legacy sections only.
func TestSync_RHA18_VersionsKeepWhatTheOtherDoesNotKnow(t *testing.T) {
	_, b, bCfg := twoNodes(t)
	edit(t, bCfg, "hostname: fw-a", "schema_version: 2\ntime:\n  tz: Europe/Berlin\nhostname: fw-a")
	own, _ := os.ReadFile(bCfg)
	sec, err := SharedSectionsOf(own)
	if err != nil {
		t.Fatal(err)
	}
	delete(sec, "time") // what a 2.1.79 sender sends: no time, no known
	for _, tc := range []struct {
		name     string
		known    []string
		keepTime bool
	}{
		{"older sender", nil, true},
		{"sender that knows time and has none", SharedSections, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := b.merged(sec, nil, tc.known)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(doc), "tz: Europe/Berlin"); got != tc.keepTime {
				t.Errorf("time kept = %v, want %v:\n%s", got, tc.keepTime, doc)
			}
		})
	}
	for _, tc := range []struct {
		theirs        []string
		common, unkwn string
	}{
		{nil, "firewall vpn dns monitor performance", "time"},
		{SharedSections, "firewall vpn dns monitor performance time", ""},
		{[]string{"firewall", "dns", "time", "future"}, "firewall dns time", "vpn monitor performance"},
	} {
		if c, u := strings.Join(CommonSections(tc.theirs), " "), strings.Join(unknownTo(tc.theirs), " "); c != tc.common || u != tc.unkwn {
			t.Errorf("known %v: common %q unknown %q, want %q %q", tc.theirs, c, u, tc.common, tc.unkwn)
		}
	}
	if _, err := b.merged(map[string]string{"time": "tz: UTC0\n"}, nil, nil); err == nil {
		t.Error("an older sender's request cannot carry time (it does not know it)")
	}
}
