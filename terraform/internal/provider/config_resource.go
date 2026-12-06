// SPDX-License-Identifier: GPL-2.0-only

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/client"
)

// configResource is the gateway document of one box. Creating or changing it applies the document under the rollback timer and confirms it; reading it
// compares the box's document with the state (drift); destroying it forgets it and leaves the box as it is.
type configResource struct{ c *client.Client }

// NewConfigResource is the dmz_config resource.
func NewConfigResource() resource.Resource { return &configResource{} }

type configModel struct {
	ID            types.String `tfsdk:"id"`
	Document      types.String `tfsdk:"document"`
	WindowMinutes types.Int64  `tfsdk:"window_minutes"`
	Save          types.Bool   `tfsdk:"save"`
	PlanHash      types.String `tfsdk:"plan_hash"`
}

func (r *configResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_config"
}

func (r *configResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The whole gateway.yml of one dmzd box. Applied under a rollback timer and confirmed; destroying it leaves the box configured.",
		Attributes: map[string]schema.Attribute{
			"id":       schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"document": schema.StringAttribute{Required: true, Description: "The gateway document (YAML). Validated at plan time."},
			"window_minutes": schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(5),
				Description: "How long the box waits for the confirm before it rolls back (1 to 60)."},
			"save":      schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true), Description: "Write the document to the box's gateway.yml when confirmed."},
			"plan_hash": schema.StringAttribute{Computed: true, Description: "The hash of the plan that was applied (the document, its rendering and the host state)."},
		},
	}
}

func (r *configResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// ModifyPlan validates the document at plan time, so `terraform plan` shows the error list of the box (R-VAL).
func (r *configResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if r.c == nil || req.Plan.Raw.IsNull() {
		return
	}
	var m configModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Document.IsUnknown() || m.Document.IsNull() {
		return
	}
	errs, err := r.c.Validate(ctx, m.Document.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeWarning(path.Root("document"), "cannot validate against the box", err.Error())
		return
	}
	if len(errs) > 0 {
		resp.Diagnostics.AddAttributeError(path.Root("document"), "the document is invalid", strings.Join(errs, "\n"))
	}
}

func (r *configResource) apply(ctx context.Context, m *configModel) error {
	doc := m.Document.ValueString()
	plan, err := r.c.PlanOf(ctx, doc)
	if err != nil {
		return err
	}
	if plan.Error != "" {
		return fmt.Errorf("the box says the apply would fail: %s", plan.Error)
	}
	id, err := r.c.Apply(ctx, client.ApplyRequest{Document: doc, Hash: plan.Hash, WindowMinutes: int(m.WindowMinutes.ValueInt64()), Save: m.Save.ValueBool(), ManagedBy: "terraform"})
	if err != nil {
		return err
	}
	if _, err := r.c.Version(ctx); err != nil { // the box must still answer after the apply, or the timer rolls it back
		return fmt.Errorf("the box did not answer after the apply (it rolls back by itself): %w", err)
	}
	if err := r.c.Confirm(ctx, id); err != nil {
		return fmt.Errorf("the apply was made but not confirmed (the box rolls back by itself): %w", err)
	}
	m.PlanHash = types.StringValue(plan.Hash)
	m.ID = types.StringValue("config")
	return nil
}

func (r *configResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m configModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &m); err != nil {
		resp.Diagnostics.AddError("apply failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *configResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m configModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &m); err != nil {
		resp.Diagnostics.AddError("apply failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Read takes the box's document as the truth: a difference from the state shows as a change in the next plan.
func (r *configResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m configModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	doc, err := r.c.Config(ctx)
	if err != nil {
		if e, ok := err.(*client.Error); ok && e.Status == 404 {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("cannot read the document from the box", err.Error())
		return
	}
	if !sameDocument(m.Document.ValueString(), doc) { // report-105: the same document in another layout is not a change
		m.Document = types.StringValue(doc)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Delete forgets the resource. The box keeps its configuration: dmzd has no "empty" configuration to fall back to.
func (r *configResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning("the box keeps its configuration", "dmz_config was removed from Terraform's state only; dmzd still runs the last applied document.")
}
