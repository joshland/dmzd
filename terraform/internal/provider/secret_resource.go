// SPDX-License-Identifier: GPL-2.0-only

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/client"
)

// secretResource is one secret file of the box (Q-SEC-4, R-API-12, docs/contracts/secret-write.md section 6). Its value is a write-only attribute: Terraform
// (1.11 or newer) never stores it in the plan or the state, and the box never sends it back. What the state holds is the box's presence answer: set, size class,
// mtime, path.
type secretResource struct{ c *client.Client }

// NewSecretResource is the dmz_secret resource.
func NewSecretResource() resource.Resource { return &secretResource{} }

type secretModel struct {
	ID           types.String `tfsdk:"id"`
	Key          types.String `tfsdk:"key"`
	Value        types.String `tfsdk:"value"` // write-only: always null in plan and state
	ValueVersion types.Int64  `tfsdk:"value_version"`
	Force        types.Bool   `tfsdk:"force"`
	Set          types.Bool   `tfsdk:"set"`
	SizeClass    types.String `tfsdk:"size_class"`
	MTime        types.String `tfsdk:"mtime"`
	Path         types.String `tfsdk:"path"`
}

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "One secret file of a dmzd box (an HA password, the tunnel broker password, the peer token, an OSPF key). The value is write-only: it is never stored in " +
			"the plan or the state and the box never returns it. Needs the admin scope and Terraform 1.11 or newer.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"key": schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Description: "The secret key as `dmzctl secret check` lists it, e.g. ha.auth_pass_file or wan.ipv6.tunnel.update.password_file."},
			"value": schema.StringAttribute{Required: true, WriteOnly: true, Sensitive: true,
				Description: "The secret (one line, at most 4096 bytes). Write-only: never in the plan or the state."},
			"value_version": schema.Int64Attribute{Optional: true,
				Description: "Change this number to send the value again (a write-only value cannot show a change by itself)."},
			"force": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				Description: "Replace a value that is already on the box (default true: this resource owns the secret)."},
			"set":        schema.BoolAttribute{Computed: true, Description: "Whether the box holds a value for this key."},
			"size_class": schema.StringAttribute{Computed: true, Description: "none, empty, short, medium or long: never the length."},
			"mtime":      schema.StringAttribute{Computed: true, Description: "When the box's file was last written."},
			"path":       schema.StringAttribute{Computed: true, Description: "The file on the box."},
		},
	}
}

func (r *secretResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("unexpected provider data", fmt.Sprintf("%T", req.ProviderData))
		return
	}
	r.c = c
}

// put sends the value and records the box's answer in m. The value is passed in and is not stored in m.
func (r *secretResource) put(ctx context.Context, m *secretModel, value string) error {
	st, err := r.c.PutSecret(ctx, m.Key.ValueString(), value, m.Force.ValueBool())
	if err != nil {
		return err
	}
	m.Value = types.StringNull()
	m.fill(st)
	return nil
}

func (m *secretModel) fill(st *client.SecretState) {
	m.ID = types.StringValue(m.Key.ValueString())
	m.Set = types.BoolValue(st.Set)
	m.SizeClass = types.StringValue(st.SizeClass)
	m.MTime = types.StringValue(st.MTime)
	m.Path = types.StringValue(st.Path)
}

// Create and Update read the value from the configuration, never from the plan or the state.
func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m secretModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	var value types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value"), &value)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.put(ctx, &m, value.ValueString()); err != nil {
		resp.Diagnostics.AddError("cannot set the secret", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m, prior secretModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	var value types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value"), &value)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if m.ValueVersion.Equal(prior.ValueVersion) && m.Force.Equal(prior.Force) {
		// nothing that asks for a new write changed: keep what the box said
		m.ID, m.Set, m.SizeClass, m.MTime, m.Path = prior.ID, prior.Set, prior.SizeClass, prior.MTime, prior.Path
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
		return
	}
	if err := r.put(ctx, &m, value.ValueString()); err != nil {
		resp.Diagnostics.AddError("cannot set the secret", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Read asks the box whether a value is there. A box without a value takes the resource out of the state, so that the next plan creates it again.
func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m secretModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	st, err := r.c.Secret(ctx, m.Key.ValueString())
	if err != nil {
		if e, ok := err.(*client.Error); ok && e.Status == 404 {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("cannot read the secret's presence from the box", err.Error())
		return
	}
	if !st.Set {
		resp.State.RemoveResource(ctx)
		return
	}
	m.Value = types.StringNull()
	m.fill(st)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Delete forgets the resource; the file stays on the box (as dmz_config leaves the configuration).
func (r *secretResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning("the box keeps the secret file", "dmz_secret was removed from Terraform's state only; the file on the box is not deleted.")
}
