// SPDX-License-Identifier: GPL-2.0-only

package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestApplyRequest_RCLI57_ManagedByIsSentOnlyWhenSet: the field that makes the box write its Terraform-managed marker is on the wire when the provider sets it
// and absent for a client that does not.
func TestApplyRequest_RCLI57_ManagedByIsSentOnlyWhenSet(t *testing.T) {
	with, _ := json.Marshal(ApplyRequest{Document: "x", ManagedBy: "terraform"})
	without, _ := json.Marshal(ApplyRequest{Document: "x"})
	if !strings.Contains(string(with), `"managed_by":"terraform"`) || strings.Contains(string(without), "managed_by") {
		t.Errorf("with %s, without %s", with, without)
	}
}

func fakeBox(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var calls []string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, `{"error":"no"}`, 401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/version":
			w.Write([]byte(`{"version":"9.9.9"}`))
		case "/v1/config":
			w.Write([]byte("hostname: fw\n"))
		case "/v1/validate":
			if strings.Contains(string(b), "bad") {
				w.Write([]byte(`{"valid":false,"errors":["wan: required"]}`))
				return
			}
			w.Write([]byte(`{"valid":true,"errors":null}`))
		case "/v1/plan":
			w.Write([]byte(`{"hash":"abc","effects":["write /etc/x"]}`))
		case "/v1/apply":
			var req ApplyRequest
			_ = json.Unmarshal(b, &req)
			if req.Hash == "stale" {
				w.WriteHeader(409)
				w.Write([]byte(`{"error":"the plan is stale"}`))
				return
			}
			w.Write([]byte(`{"pending":{"id":"p1"}}`))
		case "/v1/confirm", "/v1/rollback":
			w.Write([]byte(`{}`))
		}
	})
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	return ts, &calls
}

func pinOf(ts *httptest.Server) string {
	s := sha256.Sum256(ts.Certificate().Raw)
	return hex.EncodeToString(s[:])
}

func TestClientAgainstABox(t *testing.T) {
	ts, calls := fakeBox(t)
	c, err := New(ts.URL, "secret", pinOf(ts))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if v, err := c.Version(ctx); err != nil || v != "9.9.9" {
		t.Fatalf("version: %q %v", v, err)
	}
	if doc, err := c.Config(ctx); err != nil || doc != "hostname: fw\n" {
		t.Fatalf("config: %q %v", doc, err)
	}
	if errs, err := c.Validate(ctx, "bad"); err != nil || len(errs) != 1 {
		t.Fatalf("validate: %v %v", errs, err)
	}
	p, err := c.PlanOf(ctx, "x")
	if err != nil || p.Hash != "abc" {
		t.Fatalf("plan: %+v %v", p, err)
	}
	id, err := c.Apply(ctx, ApplyRequest{Document: "x", Hash: p.Hash, Save: true})
	if err != nil || id != "p1" {
		t.Fatalf("apply: %q %v", id, err)
	}
	if err := c.Confirm(ctx, id); err != nil {
		t.Fatal(err)
	}
	_, err = c.Apply(ctx, ApplyRequest{Document: "x", Hash: "stale"})
	if e, ok := err.(*Error); !ok || e.Status != 409 {
		t.Errorf("a stale plan is a 409 error: %v", err)
	}
	if len(*calls) < 6 {
		t.Errorf("calls: %v", *calls)
	}
}

func TestClientRefusesTheWrongCertificateAndMissingSettings(t *testing.T) {
	ts, _ := fakeBox(t)
	c, _ := New(ts.URL, "secret", strings.Repeat("0", 64))
	if _, err := c.Version(context.Background()); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("a wrong pin must fail: %v", err)
	}
	for _, tc := range []struct{ endpoint, token, pin string }{
		{"http://x", "t", "p"}, {"https://x:1", "", "p"}, {"https://x:1", "t", ""}, {"x", "t", "p"},
	} {
		if _, err := New(tc.endpoint, tc.token, tc.pin); err == nil {
			t.Errorf("%+v should be refused", tc)
		}
	}
	if _, err := New("unix:///run/dmz/dmzd.sock", "", ""); err != nil {
		t.Errorf("a unix socket needs no token or pin: %v", err)
	}
}
