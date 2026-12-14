package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

// verify_user data source

type userDataSource struct {
	client *client.Client
}

type userDataModel struct {
	ID          types.String `tfsdk:"id"`
	UserName    types.String `tfsdk:"user_name"`
	GivenName   types.String `tfsdk:"given_name"`
	FamilyName  types.String `tfsdk:"family_name"`
	DisplayName types.String `tfsdk:"display_name"`
	Email       types.String `tfsdk:"email"`
	Active      types.Bool   `tfsdk:"active"`
}

// NewUserDataSource returns the verify_user data source.
func NewUserDataSource() datasource.DataSource { return &userDataSource{} }

func (d *userDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (d *userDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Looks up an existing user by user name.",
		Attributes: map[string]schema.Attribute{
			"user_name":    schema.StringAttribute{Description: "Sign-in name to look up.", Required: true},
			"id":           schema.StringAttribute{Description: "SCIM ID of the user.", Computed: true},
			"given_name":   schema.StringAttribute{Computed: true},
			"family_name":  schema.StringAttribute{Computed: true},
			"display_name": schema.StringAttribute{Computed: true},
			"email":        schema.StringAttribute{Computed: true},
			"active":       schema.BoolAttribute{Computed: true},
		},
	}
}

func (d *userDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *userDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg userDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	u, err := d.client.FindUserByUserName(ctx, cfg.UserName.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error looking up user", err.Error())
		return
	}
	cfg.ID = types.StringValue(u.ID)
	cfg.GivenName = types.StringValue(u.GivenName)
	cfg.FamilyName = types.StringValue(u.FamilyName)
	cfg.DisplayName = types.StringValue(u.DisplayName)
	cfg.Email = types.StringValue(u.Email)
	cfg.Active = types.BoolValue(u.Active)
	resp.Diagnostics.Append(resp.State.Set(ctx, cfg)...)
}

// verify_group data source

type groupDataSource struct {
	client *client.Client
}

type groupDataModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Members     types.Set    `tfsdk:"members"`
}

// NewGroupDataSource returns the verify_group data source.
func NewGroupDataSource() datasource.DataSource { return &groupDataSource{} }

func (d *groupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func (d *groupDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Looks up an existing group by name.",
		Attributes: map[string]schema.Attribute{
			"name":        schema.StringAttribute{Description: "Group display name to look up.", Required: true},
			"id":          schema.StringAttribute{Description: "SCIM ID of the group.", Computed: true},
			"description": schema.StringAttribute{Computed: true},
			"members":     schema.SetAttribute{Description: "IDs of direct user members.", ElementType: types.StringType, Computed: true},
		},
	}
}

func (d *groupDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *groupDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg groupDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	g, err := d.client.FindGroupByName(ctx, cfg.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error looking up group", err.Error())
		return
	}
	cfg.ID = types.StringValue(g.ID)
	cfg.Description = types.StringValue(g.Description)
	cfg.Members = stringSet(g.Members)
	resp.Diagnostics.Append(resp.State.Set(ctx, cfg)...)
}

// verify_access_policy data source

type accessPolicyDataSource struct {
	client *client.Client
}

type accessPolicyDataModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
}

// NewAccessPolicyDataSource returns the verify_access_policy data source.
func NewAccessPolicyDataSource() datasource.DataSource { return &accessPolicyDataSource{} }

func (d *accessPolicyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_policy"
}

func (d *accessPolicyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Looks up an access policy by name, for `verify_oidc_application.access_policy`. " +
			"Needs the readAccessPolicies entitlement.",
		Attributes: map[string]schema.Attribute{
			"name":        schema.StringAttribute{Description: "Policy name to look up.", Required: true},
			"id":          schema.StringAttribute{Description: "Policy ID.", Computed: true},
			"description": schema.StringAttribute{Computed: true},
		},
	}
}

func (d *accessPolicyDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *accessPolicyDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg accessPolicyDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := d.client.FindAccessPolicyByName(ctx, cfg.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Error looking up access policy", err.Error())
		return
	}
	cfg.ID = types.StringValue(p.ID)
	cfg.Description = types.StringValue(p.Description)
	resp.Diagnostics.Append(resp.State.Set(ctx, cfg)...)
}
