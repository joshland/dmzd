// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// splitService is newService with the document on disk in the split layout (node.yml and dmzd.yml); it returns the paths of the two.
func splitService(t *testing.T) (*Service, string, string) {
	t.Helper()
	s, cfg := newService(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(cfg)
	np, mp := filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)
	if err := os.WriteFile(np, node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, shared, 0o640); err != nil {
		t.Fatal(err)
	}
	s.ConfigPath = mp
	return s, np, mp
}

// TestConfirm_RCFG60_SavesTheSharedPartAndNeverTheNodeFile: with the split layout the daemon reads the merged document, and the confirmed document is written
// to dmzd.yml; a document that changes a node key is not saved and node.yml stays as it was.
func TestConfirm_RCFG60_SavesTheSharedPartAndNeverTheNodeFile(t *testing.T) {
	tests := []struct {
		name      string
		change    func(doc string) string
		wantSaved bool
	}{
		{"shared key", func(d string) string {
			return strings.Replace(d, "lan_to_local: [ssh, dhcp, dns, icmp]", "lan_to_local: [ssh, dhcp, dns]", 1)
		}, true},
		{"node key", func(d string) string { return strings.Replace(d, "hostname: fw-a", "hostname: fw-z", 1) }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, np, mp := splitService(t)
			if errs := s.Validate(nil); len(errs) != 0 {
				t.Fatalf("the merged document on disk is not valid: %v", errs)
			}
			nodeBefore, _ := os.ReadFile(np)
			merged, err := config.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			doc := tc.change(string(merged))
			if doc == string(merged) {
				t.Fatal("the test change did not change the document")
			}
			p, _, err := s.Apply(context.Background(), ApplyRequest{Document: doc, Save: true, WindowMinutes: 1})
			if err != nil {
				t.Fatal(err)
			}
			err = s.Confirm(context.Background(), p.ID)
			if (err == nil) != tc.wantSaved {
				t.Errorf("confirm error = %v, want saved %v", err, tc.wantSaved)
			}
			if got, _ := os.ReadFile(np); string(got) != string(nodeBefore) {
				t.Errorf("node.yml changed:\n%s", got)
			}
			got, _ := config.ReadFile(mp)
			if (string(got) == doc) != tc.wantSaved {
				t.Errorf("the saved document equals the applied one = %v, want %v", string(got) == doc, tc.wantSaved)
			}
		})
	}
}

// TestApply_RCFG60_NodeWritableOnlyFromRootOnTheBox (Q-CFG-14): an apply that asks for node.yml to be rewritten (`dmzctl addr`) has it written at the
// confirm when it comes from root on the box; a rollback leaves node.yml as it was; from the network (or the SSH proxy) only the keys of Q-WEB-16 with
// their scope: the hostname with apply; any other node key is refused.
func TestApply_RCFG60_NodeWritableOnlyFromRootOnTheBox(t *testing.T) {
	local := context.WithValue(context.Background(), localRootKey{}, true)
	host := func(d string) string { return strings.Replace(d, "hostname: fw-a", "hostname: fw-z", 1) }
	lanAddr := func(d string) string { return strings.Replace(d, "address: 10.10.0.1/24", "address: 10.10.0.9/24", 1) }
	scope := func(sc string) context.Context { return context.WithValue(context.Background(), scopeKey{}, sc) }
	tests := []struct {
		name       string
		ctx        context.Context
		change     func(string) string
		rollback   bool
		wantRefuse bool
		wantNode   bool
	}{
		{"root on the box, confirmed", local, host, false, false, true},
		{"root on the box, rolled back", local, host, true, false, false},
		{"a LAN address from the network: root on the box only", scope("admin"), lanAddr, false, true, false},
		{"the hostname by a web user of role apply (Q-WEB-16)", scope("apply"), host, false, false, true},
		{"the hostname by a read user", scope("read"), host, false, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, np, mp := splitService(t)
			nodeBefore, _ := os.ReadFile(np)
			merged, err := config.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			p, _, err := s.Apply(tc.ctx, ApplyRequest{Document: tc.change(string(merged)), Save: true, WindowMinutes: 1, NodeWritable: true})
			var nw *NodeWriteError
			if tc.wantRefuse {
				if !errors.As(err, &nw) {
					t.Fatalf("err = %v, want a NodeWriteError", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.rollback {
				if err := s.Rollback(context.Background(), "test"); err != nil {
					t.Fatal(err)
				}
			} else if err := s.Confirm(context.Background(), p.ID); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(np)
			if changed := string(got) != string(nodeBefore); changed != tc.wantNode {
				t.Errorf("node.yml changed = %v, want %v:\n%s", changed, tc.wantNode, got)
			}
			if tc.wantNode && !strings.Contains(string(got), "fw-z") {
				t.Errorf("node.yml lacks the new hostname:\n%s", got)
			}
		})
	}
}

// TestTrustScopeHeader_RCFG60_LocalRootOnlyWithoutTheProxyHeader: the unix socket marks a call root on the box unless the SSH proxy named a scope.
func TestTrustScopeHeader_RCFG60_LocalRootOnlyWithoutTheProxyHeader(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   bool
	}{{"", true}, {"admin", false}, {"read", false}} {
		var got bool
		h := TrustScopeHeader(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = LocalRoot(r.Context()) }))
		r := httptest.NewRequest("POST", "/v1/apply", nil)
		if tc.header != "" {
			r.Header.Set(ScopeHeader, tc.header)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != tc.want {
			t.Errorf("header %q: LocalRoot = %v, want %v", tc.header, got, tc.want)
		}
	}
}
