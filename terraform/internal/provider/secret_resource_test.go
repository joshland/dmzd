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

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/client"
)

const tfSecretValue = "Tf-s3cret-9917"

func secretSchema(t *testing.T) resource.SchemaResponse {
	t.Helper()
	var sr resource.SchemaResponse
	NewSecretResource().Schema(context.Background(), resource.SchemaRequest{}, &sr)
	return sr
}

// obj builds a value of the resource's object type from attribute values (an absent one is null).
func obj(t *testing.T, sr resource.SchemaResponse, vals map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	ot := sr.Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	all := map[string]tftypes.Value{}
	for name, typ := range ot.AttributeTypes {
		if v, ok := vals[name]; ok {
			all[name] = v
		} else {
			all[name] = tftypes.NewValue(typ, nil)
		}
	}
	return tftypes.NewValue(ot, all)
}

func secretServer(t *testing.T, set bool, seen *[]string) *client.Client {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*seen = append(*seen, r.Method+" "+r.URL.Path+" "+string(b))
		if r.Method == "PUT" {
			w.Write([]byte(`{"key":"ha.auth_pass_file","path":"/etc/dmz/ha/vrrp.secret","set":true,"size_class":"medium","mtime":"2026-11-19T10:00:00Z","replaced":false}`))
			return
		}
		if set {
			w.Write([]byte(`{"key":"ha.auth_pass_file","path":"/etc/dmz/ha/vrrp.secret","set":true,"status":"ok","size_class":"medium","mtime":"2026-11-19T10:00:00Z"}`))
		} else {
			w.Write([]byte(`{"key":"ha.auth_pass_file","path":"/etc/dmz/ha/vrrp.secret","set":false,"status":"missing","size_class":"none"}`))
		}
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, err := client.New(ts.URL, "t", hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSecretResource_RAPI12_ValueIsWriteOnly : the value attribute is write-only (Terraform never stores it in plan or state), sensitive and required, and cannot be
// computed; the state attributes are the box's presence answer.
func TestSecretResource_RAPI12_ValueIsWriteOnly(t *testing.T) {
	sr := secretSchema(t)
	if d := sr.Schema.ValidateImplementation(context.Background()); d.HasError() {
		t.Fatal(d)
	}
	v := sr.Schema.Attributes["value"]
	if !v.IsWriteOnly() || !v.IsSensitive() || !v.IsRequired() || v.IsComputed() {
		t.Errorf("value: write-only %v sensitive %v required %v computed %v", v.IsWriteOnly(), v.IsSensitive(), v.IsRequired(), v.IsComputed())
	}
	for _, name := range []string{"set", "size_class", "mtime", "path"} {
		if a := sr.Schema.Attributes[name]; a == nil || !a.IsComputed() || a.IsWriteOnly() || a.IsRequired() {
			t.Errorf("%s is not a read-only attribute", name)
		}
	}
	for _, name := range []string{"hash", "content", "sha256", "length", "size"} {
		if _, has := sr.Schema.Attributes[name]; has {
			t.Errorf("the resource exposes %q of a secret", name)
		}
	}
}

// TestSecretResource_RAPI12_CreateSendsTheValueAndStoresNone : Create sends the value from the configuration to the box and the state it writes holds no value.
func TestSecretResource_RAPI12_CreateSendsTheValueAndStoresNone(t *testing.T) {
	sr := secretSchema(t)
	var seen []string
	r := &secretResource{c: secretServer(t, true, &seen)}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	plan := obj(t, sr, map[string]tftypes.Value{"key": str("ha.auth_pass_file"), "force": tftypes.NewValue(tftypes.Bool, true)})
	// the plan of a write-only attribute is null; the value is only in the configuration
	cfg := obj(t, sr, map[string]tftypes.Value{"key": str("ha.auth_pass_file"), "value": str(tfSecretValue)})
	var resp resource.CreateResponse
	resp.State = tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: sr.Schema, Raw: plan},
		Config: tfsdk.Config{Schema: sr.Schema, Raw: cfg},
	}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if len(seen) != 1 || !strings.HasPrefix(seen[0], "PUT /v1/secrets/ha.auth_pass_file ") || !strings.Contains(seen[0], `"value":"`+tfSecretValue+`"`) || !strings.Contains(seen[0], `"force":true`) {
		t.Errorf("the box saw %v", seen)
	}
	if strings.Contains(resp.State.Raw.String(), tfSecretValue) {
		t.Errorf("the state holds the value: %s", resp.State.Raw)
	}
	var m secretModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatal(d)
	}
	if !m.Value.IsNull() || !m.Set.ValueBool() || m.SizeClass.ValueString() != "medium" || m.Path.ValueString() != "/etc/dmz/ha/vrrp.secret" {
		t.Errorf("state: %+v", m)
	}
	for _, d := range resp.Diagnostics {
		if strings.Contains(d.Summary()+d.Detail(), tfSecretValue) {
			t.Errorf("a diagnostic holds the value")
		}
	}
}

// TestSecretResource_RAPI12_ErrorNeverHoldsTheValue : a refusal from the box (409, 403) shows its error text, not the value.
func TestSecretResource_RAPI12_ErrorNeverHoldsTheValue(t *testing.T) {
	sr := secretSchema(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		w.Write([]byte(`{"error":"ha.auth_pass_file: a value is already set; nothing changed (force replaces it)"}`))
	}))
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, _ := client.New(ts.URL, "t", hex.EncodeToString(sum[:]))
	r := &secretResource{c: c}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	plan := obj(t, sr, map[string]tftypes.Value{"key": str("ha.auth_pass_file"), "force": tftypes.NewValue(tftypes.Bool, false)})
	cfg := obj(t, sr, map[string]tftypes.Value{"key": str("ha.auth_pass_file"), "value": str(tfSecretValue)})
	var resp resource.CreateResponse
	resp.State = tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sr.Schema, Raw: plan}, Config: tfsdk.Config{Schema: sr.Schema, Raw: cfg}}, &resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("a 409 is not an error")
	}
	for _, d := range resp.Diagnostics {
		if strings.Contains(d.Summary()+d.Detail(), tfSecretValue) || !strings.Contains(d.Detail(), "409") {
			t.Errorf("diagnostic: %s / %s", d.Summary(), d.Detail())
		}
	}
}

// TestSecretResource_RAPI12_ReadIsPresenceOnly : Read asks the presence of the key; a box that holds no value takes the resource out of the state; the request has no
// body and the answer is not stored beyond the presence fields.
func TestSecretResource_RAPI12_ReadIsPresenceOnly(t *testing.T) {
	sr := secretSchema(t)
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	state := obj(t, sr, map[string]tftypes.Value{"id": str("ha.auth_pass_file"), "key": str("ha.auth_pass_file"), "force": tftypes.NewValue(tftypes.Bool, true),
		"set": tftypes.NewValue(tftypes.Bool, true), "size_class": str("medium"), "mtime": str("old"), "path": str("/etc/dmz/ha/vrrp.secret")})
	for _, set := range []bool{true, false} {
		var seen []string
		r := &secretResource{c: secretServer(t, set, &seen)}
		resp := resource.ReadResponse{State: tfsdk.State{Schema: sr.Schema, Raw: state}}
		r.Read(context.Background(), resource.ReadRequest{State: tfsdk.State{Schema: sr.Schema, Raw: state}}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatal(resp.Diagnostics)
		}
		if len(seen) != 1 || seen[0] != "GET /v1/secrets/ha.auth_pass_file " {
			t.Errorf("the box saw %v", seen)
		}
		if set && resp.State.Raw.IsNull() {
			t.Error("a present secret was removed from the state")
		}
		if !set && !resp.State.Raw.IsNull() {
			t.Error("a missing secret stayed in the state")
		}
	}
}
