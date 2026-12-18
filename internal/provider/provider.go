// Package provider implements the IBM Verify Terraform provider.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var _ provider.Provider = &verifyProvider{}

type verifyProvider struct {
	version string
}

type providerModel struct {
	Tenant       types.String `tfsdk:"tenant"`
	ClientID     types.String `tfsdk:"client_id"`
	ClientSecret types.String `tfsdk:"client_secret"`
}

// New returns a provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &verifyProvider{version: version}
	}
}

func (p *verifyProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "verify"
	resp.Version = p.version
}

func (p *verifyProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages users, groups, AI agents and OpenID Connect applications in an IBM Verify SaaS tenant. " +
			"Authenticates with an API client using the client credentials grant.",
		Attributes: map[string]schema.Attribute{
			"tenant": schema.StringAttribute{
				Description: "Tenant hostname, e.g. `mytenant.verify.ibm.com`. Can also be set with `VERIFY_TENANT`.",
				Optional:    true,
			},
			"client_id": schema.StringAttribute{
				Description: "API client ID. Can also be set with `VERIFY_CLIENT_ID`.",
				Optional:    true,
			},
			"client_secret": schema.StringAttribute{
				Description: "API client secret. Can also be set with `VERIFY_CLIENT_SECRET`.",
				Optional:    true,
				Sensitive:   true,
			},
		},
	}
}

func (p *verifyProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	tenant := valueOrEnv(cfg.Tenant, "VERIFY_TENANT")
	clientID := valueOrEnv(cfg.ClientID, "VERIFY_CLIENT_ID")
	clientSecret := valueOrEnv(cfg.ClientSecret, "VERIFY_CLIENT_SECRET")

	for name, v := range map[string]string{"tenant": tenant, "client_id": clientID, "client_secret": clientSecret} {
		if v == "" {
			resp.Diagnostics.AddError("Missing provider configuration",
				"The provider attribute \""+name+"\" is not set and its environment variable is empty.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	c, err := client.New(client.Config{
		Tenant:       tenant,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		UserAgent:    "terraform-provider-verify/" + p.version,
	})
	if err != nil {
		resp.Diagnostics.AddError("Unable to create Verify client", err.Error())
		return
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *verifyProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewUserResource,
		NewGroupResource,
		NewOIDCApplicationResource,
		NewApplicationAccessResource,
		NewAgentResource,
		NewAgentLinkResource,
		NewAuthDetailTypeResource,
		NewCustomAttributeResource,
		NewAccessPolicyResource,
		NewPlaybookResource,
		NewEventTypeResource,
		NewSecretResource,
		NewSignalStreamResource,
		NewTokenTypeResource,
	}
}

func (p *verifyProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewUserDataSource,
		NewGroupDataSource,
		NewAccessPolicyDataSource,
	}
}

func valueOrEnv(v types.String, env string) string {
	if !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
		return v.ValueString()
	}
	return os.Getenv(env)
}
