package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &tokenTypeResource{}
	_ resource.ResourceWithImportState = &tokenTypeResource{}
)

type tokenTypeResource struct{ client *client.Client }

type tokenTypeModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Type        types.String `tfsdk:"type"`
	Issuer      types.String `tfsdk:"issuer"`
	JWKSURI     types.String `tfsdk:"jwks_uri"`
	SubjectID   types.String `tfsdk:"subject_claim"`
	SearchBy    types.String `tfsdk:"search_by"`
	EntityType  types.String `tfsdk:"entity_type"`
	JITP        types.Bool   `tfsdk:"jit_provisioning"`
}

// NewTokenTypeResource returns the verify_token_type resource.
func NewTokenTypeResource() resource.Resource { return &tokenTypeResource{} }

func (r *tokenTypeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_token_type"
}

func (r *tokenTypeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "An STS token type: an external JWT issuer Verify accepts as a subject or actor token in a " +
			"token exchange, and how it maps the token to an identity. For agents, the token's subject is " +
			"matched against the agents' external IDs. Needs manageSTSClients.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{
				Description:   "Token type name; it is what a token exchange names as subject_token_type or actor_token_type. Changing it replaces the token type.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
			"type": schema.StringAttribute{
				Description: "Token format URN.",
				Optional:    true, Computed: true,
				Default: stringdefault.StaticString("urn:ietf:params:oauth:token-type:jwt"),
			},
			"issuer": schema.StringAttribute{
				Description: "The token's iss, e.g. the AWS account's outbound identity issuer or https://accounts.google.com.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^https://\S+$`), "must be an https URL")},
			},
			"jwks_uri": schema.StringAttribute{
				Description: "Where Verify fetches the issuer's signing keys.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^https://\S+$`), "must be an https URL")},
			},
			"subject_claim": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("sub")},
			"search_by": schema.StringAttribute{
				Description: "How the subject is looked up: externalid matches agents' external IDs.",
				Optional:    true, Computed: true, Default: stringdefault.StaticString("externalid"),
			},
			"entity_type": schema.StringAttribute{
				Description: "agent (default) or user.",
				Optional:    true, Computed: true, Default: stringdefault.StaticString("agent"),
				Validators: []validator.String{stringvalidator.OneOf("agent", "user")},
			},
			"jit_provisioning": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
		},
	}
}

func (r *tokenTypeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *tokenTypeModel) toAPI() client.TokenType {
	return client.TokenType{
		Name: m.Name.ValueString(), Type: m.Type.ValueString(), Description: m.Description.ValueString(),
		Issuer: m.Issuer.ValueString(), JWKSURI: m.JWKSURI.ValueString(),
		IdentityMapping: client.TokenTypeMapping{SubjectID: m.SubjectID.ValueString(), SearchBy: m.SearchBy.ValueString(),
			EntityType: m.EntityType.ValueString(), JITP: m.JITP.ValueBool()},
	}
}

func (m *tokenTypeModel) fromAPI(t *client.TokenType) {
	m.ID = types.StringValue(t.ID)
	m.Name = types.StringValue(t.Name)
	m.Description = types.StringValue(t.Description)
	m.Type = types.StringValue(t.Type)
	m.Issuer = types.StringValue(t.Issuer)
	m.JWKSURI = types.StringValue(t.JWKSURI)
	m.SubjectID = types.StringValue(t.IdentityMapping.SubjectID)
	m.SearchBy = types.StringValue(t.IdentityMapping.SearchBy)
	if t.IdentityMapping.EntityType != "" {
		m.EntityType = types.StringValue(t.IdentityMapping.EntityType)
	}
	m.JITP = types.BoolValue(t.IdentityMapping.JITP)
}

func (r *tokenTypeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan tokenTypeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.CreateTokenType(ctx, plan.toAPI())
	if err != nil {
		resp.Diagnostics.AddError("Error creating token type", err.Error())
		return
	}
	plan.fromAPI(t)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *tokenTypeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state tokenTypeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.GetTokenType(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading token type", err.Error())
		return
	}
	state.fromAPI(t)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *tokenTypeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state tokenTypeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.UpdateTokenType(ctx, state.ID.ValueString(), plan.toAPI())
	if err != nil {
		resp.Diagnostics.AddError("Error updating token type", err.Error())
		return
	}
	plan.fromAPI(t)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *tokenTypeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state tokenTypeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteTokenType(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting token type", err.Error())
	}
}

// ImportState accepts the token type name or its ID.
func (r *tokenTypeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if t, err := r.client.FindTokenTypeByName(ctx, req.ID); err == nil {
		id = t.ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
