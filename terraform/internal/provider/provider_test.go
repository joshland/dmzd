// SPDX-License-Identifier: GPL-2.0-only

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/client"
)

// The framework validates every schema when it serves; the same check as a test.
func TestSchemasAreValid(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	var pr provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &pr)
	if d := pr.Schema.ValidateImplementation(ctx); d.HasError() {
		t.Errorf("provider schema: %v", d)
	}
	for _, mk := range p.Resources(ctx) {
		var r resource.SchemaResponse
		mk().Schema(ctx, resource.SchemaRequest{}, &r)
		if d := r.Schema.ValidateImplementation(ctx); d.HasError() {
			t.Errorf("resource schema: %v", d)
		}
	}
	for _, mk := range p.DataSources(ctx) {
		var r datasource.SchemaResponse
		mk().Schema(ctx, datasource.SchemaRequest{}, &r)
		if d := r.Schema.ValidateImplementation(ctx); d.HasError() {
			t.Errorf("data source schema: %v", d)
		}
	}
}

func TestApplyPlansAppliesAndConfirms(t *testing.T) {
	var calls []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		switch r.URL.Path {
		case "/v1/plan":
			w.Write([]byte(`{"hash":"h1"}`))
		case "/v1/apply":
			b, _ := io.ReadAll(r.Body)
			// R-CLI-57: the provider marks its apply so the box writes the Terraform-managed marker
			if !strings.Contains(string(b), `"managed_by":"terraform"`) {
				t.Errorf("apply body lacks managed_by: %s", b)
			}
			if !strings.Contains(string(b), `"hash":"h1"`) || !strings.Contains(string(b), `"window_minutes":7`) {
				t.Errorf("apply body: %s", b)
			}
			w.Write([]byte(`{"pending":{"id":"p9"}}`))
		default:
			w.Write([]byte(`{"version":"1"}`))
		}
	}))
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, err := client.New(ts.URL, "t", hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	r := &configResource{c: c}
	m := configModel{Document: types.StringValue("hostname: x\n"), WindowMinutes: types.Int64Value(7), Save: types.BoolValue(true)}
	if err := r.apply(context.Background(), &m); err != nil {
		t.Fatal(err)
	}
	if m.PlanHash.ValueString() != "h1" || m.ID.ValueString() != "config" {
		t.Errorf("state: %+v", m)
	}
	if strings.Join(calls, " ") != "/v1/plan /v1/apply /v1/version /v1/confirm" {
		t.Errorf("order of calls: %v", calls)
	}
}
