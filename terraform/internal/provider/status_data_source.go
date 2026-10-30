// SPDX-License-Identifier: GPL-2.0-only

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/client"
)

type statusDataSource struct{ c *client.Client }

// NewStatusDataSource is the dmz_status data source.
func NewStatusDataSource() datasource.DataSource { return &statusDataSource{} }

type statusModel struct {
	Version types.String `tfsdk:"version"`
}

func (d *statusDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_status"
}

func (d *statusDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{Description: "dmzd's version, to check that the endpoint and token work.",
		Attributes: map[string]schema.Attribute{"version": schema.StringAttribute{Computed: true}}}
}

func (d *statusDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if c, ok := req.ProviderData.(*client.Client); ok {
		d.c = c
	}
}

func (d *statusDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	v, err := d.c.Version(ctx)
	if err != nil {
		resp.Diagnostics.AddError("cannot reach dmzd", fmt.Sprint(err))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &statusModel{Version: types.StringValue(v)})...)
}
