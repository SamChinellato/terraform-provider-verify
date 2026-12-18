package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &oidcApplicationResource{}
	_ resource.ResourceWithImportState = &oidcApplicationResource{}
)

type oidcApplicationResource struct {
	client *client.Client
}

type oidcApplicationModel struct {
	ID                         types.String `tfsdk:"id"`
	Name                       types.String `tfsdk:"name"`
	Description                types.String `tfsdk:"description"`
	TemplateID                 types.String `tfsdk:"template_id"`
	Enabled                    types.Bool   `tfsdk:"enabled"`
	VisibleOnLaunchpad         types.Bool   `tfsdk:"visible_on_launchpad"`
	ApplicationURL             types.String `tfsdk:"application_url"`
	RedirectURIs               types.List   `tfsdk:"redirect_uris"`
	PostLogoutRedirectURIs     types.List   `tfsdk:"post_logout_redirect_uris"`
	GrantTypes                 types.Set    `tfsdk:"grant_types"`
	RequirePKCE                types.Bool   `tfsdk:"require_pkce"`
	ClientAuthMethod           types.String `tfsdk:"client_auth_method"`
	PublicClient               types.Bool   `tfsdk:"public_client"`
	ConsentAction              types.String `tfsdk:"consent_action"`
	AccessTokenFormat          types.String `tfsdk:"access_token_format"`
	Audiences                  types.List   `tfsdk:"audiences"`
	IncludeClientIDInAudiences types.Bool   `tfsdk:"include_client_id_in_audiences"`
	IDTokenSigningAlg          types.String `tfsdk:"id_token_signing_alg"`
	AccessTokenLifetime        types.Int64  `tfsdk:"access_token_lifetime"`
	RefreshToken               types.Bool   `tfsdk:"refresh_token"`
	RefreshTokenLifetime       types.Int64  `tfsdk:"refresh_token_lifetime"`
	IDTokenClaims              types.List   `tfsdk:"id_token_claims"`
	AccessTokenClaims          types.List   `tfsdk:"access_token_claims"`
	AccessPolicy               types.Object `tfsdk:"access_policy"`
	ClientGroups               types.Object `tfsdk:"client_groups"`
	IntrospectAuthorization    types.String `tfsdk:"introspect_authorization"`
	TokenExchange              types.Object `tfsdk:"token_exchange"`
	AuthorizationDetails       types.Object `tfsdk:"authorization_details"`
	CIBA                       types.Object `tfsdk:"ciba"`
	ClientID                   types.String `tfsdk:"client_id"`
	ClientSecret               types.String `tfsdk:"client_secret"`
}

type claimModel struct {
	Name            types.String `tfsdk:"name"`
	Source          types.String `tfsdk:"source"`
	Value           types.String `tfsdk:"value"`
	UpdateOnRefresh types.Bool   `tfsdk:"update_on_refresh"`
}

var claimAttrTypes = map[string]attr.Type{
	"name":              types.StringType,
	"source":            types.StringType,
	"value":             types.StringType,
	"update_on_refresh": types.BoolType,
}

var claimObjectType = types.ObjectType{AttrTypes: claimAttrTypes}

// NewOIDCApplicationResource returns the verify_oidc_application resource.
func NewOIDCApplicationResource() resource.Resource { return &oidcApplicationResource{} }

func (r *oidcApplicationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc_application"
}

func claimsAttribute(description string) schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		Description: description,
		Optional:    true,
		Computed:    true,
		Default:     listdefault.StaticValue(types.ListValueMust(claimObjectType, nil)),
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				"name": schema.StringAttribute{
					Description: "Claim name in the token, e.g. `groups`.",
					Required:    true,
				},
				"source": schema.StringAttribute{
					Description: "Verify attribute to read the value from, by name (e.g. `groupIds`) or ID. Set this or `value`.",
					Optional:    true,
				},
				"value": schema.StringAttribute{
					Description: "A fixed JSON value for the claim, e.g. `jsonencode({ sub = verify_agent.a.id })` for `may_act`. Set this or `source`.",
					Optional:    true,
				},
				"update_on_refresh": schema.BoolAttribute{
					Description: "Recompute the claim when the token is refreshed.",
					Optional:    true,
					Computed:    true,
					Default:     booldefault.StaticBool(false),
				},
			},
		},
	}
}

func (r *oidcApplicationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	emptyList := listdefault.StaticValue(types.ListValueMust(types.StringType, nil))

	defer func() {
		for k, v := range optionalBlockAttributes() {
			resp.Schema.Attributes[k] = v
		}
	}()
	resp.Schema = schema.Schema{
		Description: "A custom OpenID Connect application.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Application ID.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{Description: "Application name.", Required: true},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"template_id": schema.StringAttribute{
				Description: "Application template. Defaults to the custom OpenID Connect template (`998`). Changing it replaces the application.",
				Optional:    true,
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplaceIfConfigured(),
				},
			},
			"enabled": schema.BoolAttribute{
				Description: "Whether the application is active.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"visible_on_launchpad": schema.BoolAttribute{
				Description: "Show the application on users' launchpad.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
			},
			"application_url": schema.StringAttribute{
				Description: "Application URL. Not needed for applications with no sign-in page.",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
			},
			"redirect_uris": schema.ListAttribute{
				Description: "Allowed redirect URIs.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptyList,
			},
			"post_logout_redirect_uris": schema.ListAttribute{
				Description: "Where users may be sent after signing out.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptyList,
			},
			"grant_types": schema.SetAttribute{
				Description: "Enabled grant types: " + strings.Join(grantTypeNames(), ", ") + ".",
				ElementType: types.StringType,
				Required:    true,
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(stringvalidator.OneOf(grantTypeNames()...)),
				},
			},
			"require_pkce": schema.BoolAttribute{
				Description: "Require proof key for code exchange (PKCE).",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"client_auth_method": schema.StringAttribute{
				Description: "Token endpoint client authentication method, e.g. `client_secret_basic`, " +
					"`client_secret_post`, `private_key_jwt` or `default`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("default"),
			},
			"public_client": schema.BoolAttribute{
				Description: "Do not generate a client secret.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
			},
			"consent_action": schema.StringAttribute{
				Description: "When to ask users for consent: `always_prompt` or `never_prompt`.",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("always_prompt"),
				Validators:  []validator.String{stringvalidator.OneOf("always_prompt", "never_prompt")},
			},
			"access_token_format": schema.StringAttribute{
				Description: "Access token format: `default` (opaque) or `jwt`.",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("default"),
				Validators:  []validator.String{stringvalidator.OneOf("default", "jwt")},
			},
			"audiences": schema.ListAttribute{
				Description: "Access token audiences.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptyList,
			},
			"include_client_id_in_audiences": schema.BoolAttribute{
				Description: "Also add the application's own client ID to the audiences. The client ID only exists " +
					"after creation, so the provider adds it with a follow-up update.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"id_token_signing_alg": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("RS256"),
			},
			"access_token_lifetime": schema.Int64Attribute{
				Description: "Access token lifetime in seconds.",
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(3600),
			},
			"refresh_token": schema.BoolAttribute{
				Description: "Issue refresh tokens.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
			},
			"refresh_token_lifetime": schema.Int64Attribute{
				Description: "Refresh token lifetime in seconds.",
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(86400),
			},
			"id_token_claims":     claimsAttribute("Claims added to the ID token and the userinfo response."),
			"access_token_claims": claimsAttribute("Claims added to JWT access tokens and the introspection response."),
			"client_id": schema.StringAttribute{
				Description:   "Client ID generated by Verify.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"client_secret": schema.StringAttribute{
				Description:   "Client secret generated by Verify.",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *oidcApplicationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// toSpec converts the model to a spec, resolving claim source attribute names
// to IDs.
func (r *oidcApplicationResource) toSpec(ctx context.Context, m *oidcApplicationModel, diags *diag.Diagnostics) *oidcSpec {
	s := &oidcSpec{
		Name:               m.Name.ValueString(),
		Description:        m.Description.ValueString(),
		TemplateID:         m.TemplateID.ValueString(),
		Enabled:            m.Enabled.ValueBool(),
		VisibleOnLaunchpad: m.VisibleOnLaunchpad.ValueBool(),
		ApplicationURL:     m.ApplicationURL.ValueString(),
		RequirePKCE:        m.RequirePKCE.ValueBool(),
		ClientAuthMethod:   m.ClientAuthMethod.ValueString(),
		PublicClient:       m.PublicClient.ValueBool(),
		ConsentAction:      m.ConsentAction.ValueString(),
		AccessTokenFormat:  m.AccessTokenFormat.ValueString(),
		IncludeClientIDAud: m.IncludeClientIDInAudiences.ValueBool(),
		IDTokenSigningAlg:  m.IDTokenSigningAlg.ValueString(),
		AccessTokenExpiry:  m.AccessTokenLifetime.ValueInt64(),
		RefreshToken:       m.RefreshToken.ValueBool(),
		RefreshTokenExpiry: m.RefreshTokenLifetime.ValueInt64(),
	}
	diags.Append(m.RedirectURIs.ElementsAs(ctx, &s.RedirectURIs, false)...)
	diags.Append(m.PostLogoutRedirectURIs.ElementsAs(ctx, &s.PostLogoutURIs, false)...)
	diags.Append(m.GrantTypes.ElementsAs(ctx, &s.GrantTypes, false)...)
	diags.Append(m.Audiences.ElementsAs(ctx, &s.Audiences, false)...)

	optionalToSpec(ctx, m, s, diags)
	s.IDTokenClaims = r.claimsToSpec(ctx, m.IDTokenClaims, diags)
	s.AccessTokenClaims = r.claimsToSpec(ctx, m.AccessTokenClaims, diags)
	return s
}

func (r *oidcApplicationResource) claimsToSpec(ctx context.Context, list types.List, diags *diag.Diagnostics) []claim {
	var models []claimModel
	diags.Append(list.ElementsAs(ctx, &models, false)...)
	out := make([]claim, 0, len(models))
	for _, cm := range models {
		hasSource := !cm.Source.IsNull() && cm.Source.ValueString() != ""
		hasValue := !cm.Value.IsNull() && cm.Value.ValueString() != ""
		if hasSource == hasValue {
			diags.AddError("Invalid claim", "claim "+cm.Name.ValueString()+" needs exactly one of source or value")
			continue
		}
		if hasValue {
			out = append(out, claim{Name: cm.Name.ValueString(), Value: cm.Value.ValueString(), UpdateOnRefresh: cm.UpdateOnRefresh.ValueBool()})
			continue
		}
		id, err := r.client.ResolveAttributeID(ctx, cm.Source.ValueString())
		if err != nil {
			diags.AddError("Unknown claim source attribute", err.Error())
			continue
		}
		out = append(out, claim{Name: cm.Name.ValueString(), SourceID: id, UpdateOnRefresh: cm.UpdateOnRefresh.ValueBool()})
	}
	return out
}

// fromSpec writes a spec read from Verify into the model. prior supplies the
// attribute names used in configuration so that claim sources round-trip.
func (r *oidcApplicationResource) fromSpec(ctx context.Context, id string, s *oidcSpec, m *oidcApplicationModel, diags *diag.Diagnostics) {
	priorOf := func(list types.List, value bool) map[string]string {
		var models []claimModel
		out := map[string]string{}
		if list.IsNull() || list.IsUnknown() {
			return out
		}
		list.ElementsAs(ctx, &models, false)
		for _, cm := range models {
			if value {
				out[cm.Name.ValueString()] = cm.Value.ValueString()
			} else {
				out[cm.Name.ValueString()] = cm.Source.ValueString()
			}
		}
		return out
	}
	idPrior, idPriorV := priorOf(m.IDTokenClaims, false), priorOf(m.IDTokenClaims, true)
	atPrior, atPriorV := priorOf(m.AccessTokenClaims, false), priorOf(m.AccessTokenClaims, true)

	m.ID = types.StringValue(id)
	m.Name = types.StringValue(s.Name)
	m.Description = types.StringValue(s.Description)
	m.TemplateID = types.StringValue(s.TemplateID)
	m.Enabled = types.BoolValue(s.Enabled)
	m.VisibleOnLaunchpad = types.BoolValue(s.VisibleOnLaunchpad)
	m.ApplicationURL = types.StringValue(s.ApplicationURL)
	// Verify may return URI lists in another order. Keep the order already in the model (the plan or
	// prior state) when the members are the same, so a reorder is neither drift nor an apply error.
	m.RedirectURIs = stringList(keepOrder(ctx, m.RedirectURIs, s.RedirectURIs), diags)
	m.PostLogoutRedirectURIs = stringList(keepOrder(ctx, m.PostLogoutRedirectURIs, s.PostLogoutURIs), diags)
	m.GrantTypes = stringSet(s.GrantTypes)
	m.RequirePKCE = types.BoolValue(s.RequirePKCE)
	m.ClientAuthMethod = types.StringValue(s.ClientAuthMethod)
	m.PublicClient = types.BoolValue(s.PublicClient)
	if s.ConsentAction != "" {
		m.ConsentAction = types.StringValue(s.ConsentAction)
	}
	m.AccessTokenFormat = types.StringValue(s.AccessTokenFormat)
	m.Audiences = stringList(s.Audiences, diags)
	m.IncludeClientIDInAudiences = types.BoolValue(s.IncludeClientIDAud)
	m.IDTokenSigningAlg = types.StringValue(s.IDTokenSigningAlg)
	m.AccessTokenLifetime = types.Int64Value(s.AccessTokenExpiry)
	m.RefreshToken = types.BoolValue(s.RefreshToken)
	m.RefreshTokenLifetime = types.Int64Value(s.RefreshTokenExpiry)
	m.IDTokenClaims = r.claimsFromSpec(ctx, s.IDTokenClaims, idPrior, idPriorV, diags)
	m.AccessTokenClaims = r.claimsFromSpec(ctx, s.AccessTokenClaims, atPrior, atPriorV, diags)
	optionalFromSpec(ctx, s, m, diags)
	m.ClientID = types.StringValue(s.ClientID)
	// Verify may omit or mask the secret on reads; keep what we already have.
	if secret := s.ClientSecret; secret != "" && strings.Trim(secret, "*") != "" {
		m.ClientSecret = types.StringValue(secret)
	} else if m.ClientSecret.IsUnknown() || m.ClientSecret.IsNull() {
		m.ClientSecret = types.StringValue("")
	}
}

func (r *oidcApplicationResource) claimsFromSpec(ctx context.Context, claims []claim, prior, priorValues map[string]string, diags *diag.Diagnostics) types.List {
	elems := make([]attr.Value, 0, len(claims))
	for _, c := range claims {
		source, value := types.StringNull(), types.StringNull()
		if c.Value != "" {
			value = types.StringValue(c.Value)
			// Keep the configured JSON text when Verify returns the same document.
			if p, ok := priorValues[c.Name]; ok {
				if a, err1 := canonicalJSON(p); err1 == nil {
					if b, err2 := canonicalJSON(c.Value); err2 == nil && a == b {
						value = types.StringValue(p)
					}
				}
			}
		} else {
			source = types.StringValue(r.client.AttributeName(ctx, c.SourceID, prior[c.Name]))
		}
		obj, d := types.ObjectValue(claimAttrTypes, map[string]attr.Value{
			"name":              types.StringValue(c.Name),
			"source":            source,
			"value":             value,
			"update_on_refresh": types.BoolValue(c.UpdateOnRefresh),
		})
		diags.Append(d...)
		elems = append(elems, obj)
	}
	l, d := types.ListValue(claimObjectType, elems)
	diags.Append(d...)
	return l
}

// keepOrder returns prior's order when got holds exactly the same strings (as a multiset), else got.
func keepOrder(ctx context.Context, prior types.List, got []string) []string {
	if prior.IsNull() || prior.IsUnknown() {
		return got
	}
	var want []string
	if d := prior.ElementsAs(ctx, &want, false); d.HasError() || len(want) != len(got) {
		return got
	}
	count := map[string]int{}
	for _, v := range got {
		count[v]++
	}
	for _, v := range want {
		if count[v] == 0 {
			return got
		}
		count[v]--
	}
	return want
}

func stringList(values []string, diags *diag.Diagnostics) types.List {
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	l, d := types.ListValue(types.StringType, elems)
	diags.Append(d...)
	return l
}

func (r *oidcApplicationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan oidcApplicationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	spec := r.toSpec(ctx, &plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	doc := newOIDCDocument()
	apply(doc, spec)
	id, err := r.client.CreateApplication(ctx, doc)
	if err != nil {
		resp.Diagnostics.AddError("Error creating OIDC application", err.Error())
		return
	}
	// Save the ID straight away so a failure below doesn't orphan the app.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)

	unlock := r.client.LockApplication(id)
	defer unlock()
	current, err := r.client.GetApplication(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Error reading OIDC application after create", err.Error())
		return
	}
	// The client secret is typically only returned right after creation.
	created := extract(current, spec.IncludeClientIDAud)
	if spec.IncludeClientIDAud {
		apply(current, spec)
		if err := r.client.UpdateApplication(ctx, id, current); err != nil {
			resp.Diagnostics.AddError("Error adding client ID to audiences", err.Error())
			return
		}
		if current, err = r.client.GetApplication(ctx, id); err != nil {
			resp.Diagnostics.AddError("Error reading OIDC application after update", err.Error())
			return
		}
	}

	final := extract(current, spec.IncludeClientIDAud)
	if final.ClientSecret == "" {
		final.ClientSecret = created.ClientSecret
	}
	r.fromSpec(ctx, id, final, &plan, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *oidcApplicationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state oidcApplicationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	doc, err := r.client.GetApplication(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading OIDC application", err.Error())
		return
	}
	include := false
	if !state.IncludeClientIDInAudiences.IsNull() {
		include = state.IncludeClientIDInAudiences.ValueBool()
	}
	r.fromSpec(ctx, state.ID.ValueString(), extract(doc, include), &state, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *oidcApplicationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state oidcApplicationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	spec := r.toSpec(ctx, &plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()

	unlock := r.client.LockApplication(id)
	defer unlock()
	doc, err := r.client.GetApplication(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Error reading OIDC application before update", err.Error())
		return
	}
	apply(doc, spec)
	if err := r.client.UpdateApplication(ctx, id, doc); err != nil {
		resp.Diagnostics.AddError("Error updating OIDC application", err.Error())
		return
	}
	if doc, err = r.client.GetApplication(ctx, id); err != nil {
		resp.Diagnostics.AddError("Error reading OIDC application after update", err.Error())
		return
	}
	plan.ClientSecret = state.ClientSecret
	r.fromSpec(ctx, id, extract(doc, spec.IncludeClientIDAud), &plan, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *oidcApplicationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state oidcApplicationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteApplication(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting OIDC application", err.Error())
	}
}

func (r *oidcApplicationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
