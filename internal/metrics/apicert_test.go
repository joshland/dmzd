// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// TestAPICert_RAPI20_Metrics: a node with the pair CA exports whether its API certificate is the CA's and the seconds left of the certificate and of
// the CA (AL-API-1 reads them); a node without the CA exports none of them.
func TestAPICert_RAPI20_Metrics(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	src := &Source{Root: root, Now: func() time.Time { return now }}
	if _, ok := src.Collect(context.Background()).Get("dmz_api_cert_pair_ca"); ok {
		t.Fatal("a node without the CA exports the certificate's state")
	}
	ca, _, err := pairca.Ensure(root, "fw", now)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := src.Collect(context.Background()).Get("dmz_api_cert_pair_ca"); !ok || v != 0 {
		t.Fatalf("the CA and no certificate: %v %v", v, ok)
	}
	crt := filepath.Join(root, APICertFile)
	if _, err := pairca.EnsureNodeCert(crt, filepath.Join(root, "etc/dmz/api.key"), ca, pairca.Names{IPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}, now); err != nil {
		t.Fatal(err)
	}
	sn := src.Collect(context.Background())
	if v, ok := sn.Get("dmz_api_cert_pair_ca"); !ok || v != 1 {
		t.Errorf("issued by the CA: %v %v", v, ok)
	}
	if v, ok := sn.Get("dmz_api_cert_seconds_left"); !ok || v != pairca.NodeValidity.Seconds() {
		t.Errorf("seconds left %v %v, want %v", v, ok, pairca.NodeValidity.Seconds())
	}
	if v, ok := sn.Get("dmz_pair_ca_seconds_left"); !ok || v < 9*365*86400 {
		t.Errorf("the CA's seconds left %v %v", v, ok)
	}
}
