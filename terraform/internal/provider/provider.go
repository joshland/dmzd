// SPDX-License-Identifier: GPL-2.0-only

// Package provider is the Terraform provider for dmzd: `dmz_config` manages the whole gateway document through the management API (plan, apply under the
// rollback timer, confirm). Per-object resources follow schema v2's restructure (docs/dev/design/overlay-api-v2.md S5).
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/client"
)

// New returns the provider.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &dmzProvider{version: version} }
}

type dmzProvider struct{ version string }

type providerModel struct {
	Endpoint   types.String `tfsdk:"endpoint"`
	Token      types.String `tfsdk:"token"`
	CertSHA256 types.String `tfsdk:"cert_sha256"`
	CAFile     types.String `tfsdk:"ca_file"`
}

func (p *dmzProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName, resp.Version = "dmz", p.version
}

func (p *dmzProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a dmzd firewall through its management API.",
		Attributes: map[string]schema.Attribute{
			"endpoint":    schema.StringAttribute{Optional: true, Description: "https://host:port of the network listener, or unix:///run/dmz/dmzd.sock. Also DMZ_ENDPOINT."},
			"token":       schema.StringAttribute{Optional: true, Sensitive: true, Description: "API token with scope apply (dmzd token create NAME apply); a change to the HA peer, the overlay peer keys, the tunnel broker URL or a *_file key needs scope admin (R-SEC-39). Also DMZ_TOKEN."},
			"cert_sha256": schema.StringAttribute{Optional: true, Description: "SHA-256 (hex) of the API's self-signed certificate. Also DMZ_CERT_SHA256."},
			"ca_file":     schema.StringAttribute{Optional: true, Description: "Path of the pair CA certificate of an HA pair (dmzctl ha ca show): a certificate it issued for the endpoint host is accepted without cert_sha256. Also DMZ_CA_FILE."},
		},
	}
}

func (p *dmzProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	endpoint, token, pin := envOr(m.Endpoint, "DMZ_ENDPOINT"), envOr(m.Token, "DMZ_TOKEN"), envOr(m.CertSHA256, "DMZ_CERT_SHA256")
	if endpoint == "" {
		resp.Diagnostics.AddError("endpoint is required", "Set the provider's endpoint or DMZ_ENDPOINT.")
		return
	}
	var caPEM []byte
	if caFile := envOr(m.CAFile, "DMZ_CA_FILE"); caFile != "" { // R-API-22: the pair CA of an HA pair
		b, err := os.ReadFile(caFile)
		if err != nil {
			resp.Diagnostics.AddError("cannot read ca_file", err.Error())
			return
		}
		caPEM = b
	}
	c, err := client.NewWithCA(endpoint, token, pin, caPEM)
	if err != nil {
		resp.Diagnostics.AddError("cannot create the dmzd client", err.Error())
		return
	}
	resp.ResourceData, resp.DataSourceData = c, c
}

func (p *dmzProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewConfigResource, NewSecretResource}
}

func (p *dmzProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{NewStatusDataSource}
}
