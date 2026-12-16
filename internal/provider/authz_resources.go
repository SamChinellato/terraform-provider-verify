package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

// canonicalJSON re-encodes a JSON document with sorted keys, so semantically equal schemas
// written differently (whitespace, key order) do not show as a diff.
func canonicalJSON(s string) (string, error) {
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return "", err
	}
	b, err := json.Marshal(v)
	return string(b), err
}

type jsonValidator struct{}

func (jsonValidator) Description(context.Context) string         { return "must be a JSON object" }
func (jsonValidator) MarkdownDescription(context.Context) string { return "must be a JSON object" }
func (jsonValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(req.ConfigValue.ValueString()), &v); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid JSON", "schema must be a JSON object: "+err.Error())
	}
}

// =========================================================================================
// verify_authorization_detail_type
// =========================================================================================

var (
	_ resource.ResourceWithConfigure   = &authDetailTypeResource{}
	_ resource.ResourceWithImportState = &authDetailTypeResource{}
)

type authDetailTypeResource struct{ client *client.Client }

type authDetailTypeResourceModel struct {
	ID          types.String `tfsdk:"id"`
	Type        types.String `tfsdk:"type"`
	Description types.String `tfsdk:"description"`
	Schema      types.String `tfsdk:"schema"`
	InlineMode  types.Bool   `tfsdk:"inline_mode"`
}

// NewAuthDetailTypeResource returns the verify_authorization_detail_type resource.
func NewAuthDetailTypeResource() resource.Resource { return &authDetailTypeResource{} }

func (r *authDetailTypeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_authorization_detail_type"
}

func (r *authDetailTypeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A Rich Authorization Request (RFC 9396) type that OIDC applications may accept in " +
			"`authorization_details`. Needs the manageAuthDetailTypes entitlement.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Verify's ID for the type (base64url of `type`).",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"type": schema.StringAttribute{
				Description:   "The type URN, e.g. `urn:example:agent:action`. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^(urn:|https://)\S+$`), "must be a URN or https URI")},
			},
			"description": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString(""),
			},
			"schema": schema.StringAttribute{
				Description: "JSON Schema (as a string, e.g. `jsonencode({...})`) every entry of this type must match.",
				Required:    true,
				Validators:  []validator.String{jsonValidator{}},
			},
			"inline_mode": schema.BoolAttribute{
				Description: "Show the details inline on the consent page.",
				Optional:    true, Computed: true, Default: booldefault.StaticBool(true),
			},
		},
	}
}

func (r *authDetailTypeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *authDetailTypeResourceModel) toAPI() client.AuthDetailType {
	return client.AuthDetailType{
		Type: m.Type.ValueString(), Description: m.Description.ValueString(),
		Schema: m.Schema.ValueString(), InlineMode: m.InlineMode.ValueBool(),
	}
}

// fromAPI copies Verify's values into the model, keeping the configured schema text when it is
// the same JSON document, so formatting never shows as drift.
func (m *authDetailTypeResourceModel) fromAPI(t *client.AuthDetailType) {
	m.ID = types.StringValue(t.ID)
	m.Type = types.StringValue(t.Type)
	m.Description = types.StringValue(t.Description)
	m.InlineMode = types.BoolValue(t.InlineMode)
	got, err1 := canonicalJSON(t.Schema)
	have, err2 := canonicalJSON(m.Schema.ValueString())
	if err1 != nil || err2 != nil || got != have {
		m.Schema = types.StringValue(t.Schema)
	}
}

func (r *authDetailTypeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan authDetailTypeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.CreateAuthDetailType(ctx, plan.toAPI())
	if err != nil {
		resp.Diagnostics.AddError("Error creating authorization detail type", err.Error())
		return
	}
	plan.fromAPI(t)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *authDetailTypeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state authDetailTypeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.GetAuthDetailType(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading authorization detail type", err.Error())
		return
	}
	state.fromAPI(t)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *authDetailTypeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state authDetailTypeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.UpdateAuthDetailType(ctx, state.ID.ValueString(), plan.toAPI())
	if err != nil {
		resp.Diagnostics.AddError("Error updating authorization detail type", err.Error())
		return
	}
	plan.fromAPI(t)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *authDetailTypeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state authDetailTypeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteAuthDetailType(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting authorization detail type", err.Error())
	}
}

// ImportState accepts the type URN or Verify's ID.
func (r *authDetailTypeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if strings.HasPrefix(id, "urn:") || strings.HasPrefix(id, "https://") {
		id = client.AuthDetailTypeID(id)
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

// =========================================================================================
// verify_custom_attribute
// =========================================================================================

var (
	_ resource.ResourceWithConfigure   = &customAttributeResource{}
	_ resource.ResourceWithImportState = &customAttributeResource{}
)

type customAttributeResource struct{ client *client.Client }

type customAttributeModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Datatype    types.String `tfsdk:"datatype"`
	Tags        types.List   `tfsdk:"tags"`
	Function    types.String `tfsdk:"function"`
}

// NewCustomAttributeResource returns the verify_custom_attribute resource.
func NewCustomAttributeResource() resource.Resource { return &customAttributeResource{} }

func (r *customAttributeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_custom_attribute"
}

func (r *customAttributeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A computed attribute whose value comes from a CEL function (for example over " +
			"`requestContext.authorization_details`). Access policies test it by ID. Needs manageAttributes.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{Required: true},
			"description": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString(""),
			},
			"datatype": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString("string"),
				Validators: []validator.String{stringvalidator.OneOf("string", "boolean", "number", "multivalue")},
			},
			"tags": schema.ListAttribute{
				ElementType: types.StringType, Optional: true, Computed: true,
				Default: listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{types.StringValue("sso")})),
			},
			"function": schema.StringAttribute{
				Description: "The CEL `statements:` document (YAML), as Verify stores it in function.custom.",
				Required:    true,
			},
		},
	}
}

func (r *customAttributeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *customAttributeModel) toAPI(ctx context.Context) client.CustomAttribute {
	var tags []string
	m.Tags.ElementsAs(ctx, &tags, false)
	a := client.CustomAttribute{
		Name: m.Name.ValueString(), Description: m.Description.ValueString(),
		SourceType: "static", Datatype: m.Datatype.ValueString(), Tags: tags,
	}
	a.Function.Custom = m.Function.ValueString()
	return a
}

func (m *customAttributeModel) fromAPI(a *client.CustomAttribute) {
	m.ID = types.StringValue(a.ID)
	m.Name = types.StringValue(a.Name)
	m.Description = types.StringValue(a.Description)
	m.Datatype = types.StringValue(a.Datatype)
	m.Tags, _ = types.ListValueFrom(context.Background(), types.StringType, a.Tags)
	if strings.TrimSpace(a.Function.Custom) != strings.TrimSpace(m.Function.ValueString()) {
		m.Function = types.StringValue(a.Function.Custom)
	}
}

func (r *customAttributeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan customAttributeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.client.CreateCustomAttribute(ctx, plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error creating custom attribute", err.Error())
		return
	}
	plan.fromAPI(a)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *customAttributeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state customAttributeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.client.GetCustomAttribute(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading custom attribute", err.Error())
		return
	}
	state.fromAPI(a)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *customAttributeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state customAttributeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.client.UpdateCustomAttribute(ctx, state.ID.ValueString(), plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error updating custom attribute", err.Error())
		return
	}
	plan.fromAPI(a)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *customAttributeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state customAttributeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteCustomAttribute(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting custom attribute", err.Error())
	}
}

func (r *customAttributeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// =========================================================================================
// verify_access_policy
// =========================================================================================

var (
	_ resource.ResourceWithConfigure   = &accessPolicyResource{}
	_ resource.ResourceWithImportState = &accessPolicyResource{}
)

type accessPolicyResource struct{ client *client.Client }

type accessPolicyResourceModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Rules       []policyRule `tfsdk:"rules"`
}

type policyRule struct {
	Name         types.String `tfsdk:"name"`
	Action       types.String `tfsdk:"action"`
	AuthnMethods types.List   `tfsdk:"authn_methods"`
	WhenAllTrue  types.List   `tfsdk:"when_attributes_true"`
}

// NewAccessPolicyResource returns the verify_access_policy resource.
func NewAccessPolicyResource() resource.Resource { return &accessPolicyResource{} }

func (r *accessPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_policy"
}

func (r *accessPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "An access policy (v5 policy vault), e.g. for a token-exchange application. Rules run in " +
			"order; the first match decides. A rule with no `when_attributes_true` matches everything, so put " +
			"it last as the default. Needs manageAccessPolicies.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{Required: true},
			"description": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString(""),
			},
			"rules": schema.ListNestedAttribute{
				Required:   true,
				Validators: []validator.List{listvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name": schema.StringAttribute{Required: true},
					"action": schema.StringAttribute{
						Required:   true,
						Validators: []validator.String{stringvalidator.OneOf("ACTION_ALLOW", "ACTION_DENY", "ACTION_MFA_ALWAYS", "ACTION_MFA_PER_SESSION")},
					},
					"authn_methods": schema.ListAttribute{
						Description: "Second factors for MFA actions, e.g. `[\"anyFactor\"]`. Ignored (and never drift) on ALLOW and DENY rules, where Verify may fill in its own default.",
						ElementType: types.StringType, Optional: true, Computed: true,
						Default: listdefault.StaticValue(types.ListValueMust(types.StringType, nil)),
					},
					"when_attributes_true": schema.ListAttribute{
						Description: "IDs of custom attributes (e.g. `verify_custom_attribute.x.id`) that must all be \"true\" for the rule to match.",
						ElementType: types.StringType, Optional: true, Computed: true,
						Default: listdefault.StaticValue(types.ListValueMust(types.StringType, nil)),
					},
				}},
			},
		},
	}
}

func (r *accessPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *accessPolicyResourceModel) toAPI(ctx context.Context) client.FullAccessPolicy {
	p := client.FullAccessPolicy{Name: m.Name.ValueString(), Description: m.Description.ValueString()}
	for _, r := range m.Rules {
		var methods, attrs []string
		r.AuthnMethods.ElementsAs(ctx, &methods, false)
		r.WhenAllTrue.ElementsAs(ctx, &attrs, false)
		rule := client.PolicyRule{
			Name: r.Name.ValueString(), Conditions: []client.PolicyCondition{},
			Result: client.PolicyResult{Action: r.Action.ValueString(), ServerSideActions: []string{}, AuthnMethods: append([]string{}, methods...)},
		}
		if len(attrs) > 0 {
			c := client.PolicyCondition{Type: "customAttributes"}
			for _, a := range attrs {
				c.CustomAttributes = append(c.CustomAttributes, client.PolicyAttributeMatch{Name: a, OpCode: "IN", Values: []string{"true"}})
			}
			rule.Conditions = []client.PolicyCondition{c}
		}
		p.Rules = append(p.Rules, rule)
	}
	return p
}

// isMFA reports whether a rule action asks for a second factor; only then do authn methods matter.
func isMFA(action string) bool { return strings.HasPrefix(action, "ACTION_MFA") }

// fromAPI maps Verify's rules back. Rules with conditions this resource doesn't model are an
// error rather than silently dropped, so import never hides part of a policy.
//
// Verify fills in authn methods on ALLOW/DENY rules (e.g. "anyFactor") even when none are sent,
// and they have no effect there. For those rules the planned value is kept, so this is not drift;
// for MFA rules the stored methods are reported as they are.
func (m *accessPolicyResourceModel) fromAPI(p *client.FullAccessPolicy) error {
	planned := map[int]types.List{}
	for i, r := range m.Rules {
		planned[i] = r.AuthnMethods
	}
	m.ID = types.StringValue(p.ID)
	m.Name = types.StringValue(p.Name)
	m.Description = types.StringValue(p.Description)
	rules := make([]policyRule, 0, len(p.Rules))
	for _, r := range p.Rules {
		var attrs []string
		for _, c := range r.Conditions {
			if c.Type != "customAttributes" {
				return fmt.Errorf("rule %q has a %q condition, which verify_access_policy does not manage", r.Name, c.Type)
			}
			for _, a := range c.CustomAttributes {
				if a.OpCode != "IN" || len(a.Values) != 1 || a.Values[0] != "true" {
					return fmt.Errorf("rule %q tests attribute %s with %s %v; only IN [\"true\"] is managed", r.Name, a.Name, a.OpCode, a.Values)
				}
				attrs = append(attrs, a.Name)
			}
		}
		methods, _ := types.ListValueFrom(context.Background(), types.StringType, nonNil(r.Result.AuthnMethods))
		if !isMFA(r.Result.Action) {
			if prev, ok := planned[len(rules)]; ok && !prev.IsNull() && !prev.IsUnknown() {
				methods = prev
			} else {
				methods = types.ListValueMust(types.StringType, nil)
			}
		}
		when, _ := types.ListValueFrom(context.Background(), types.StringType, nonNil(attrs))
		rules = append(rules, policyRule{Name: types.StringValue(r.Name), Action: types.StringValue(r.Result.Action), AuthnMethods: methods, WhenAllTrue: when})
	}
	m.Rules = rules
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *accessPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan accessPolicyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.CreateAccessPolicy(ctx, plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error creating access policy", err.Error())
		return
	}
	if err := plan.fromAPI(p); err != nil {
		resp.Diagnostics.AddError("Unexpected access policy", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *accessPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state accessPolicyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.GetAccessPolicy(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading access policy", err.Error())
		return
	}
	if err := state.fromAPI(p); err != nil {
		resp.Diagnostics.AddError("Access policy changed outside Terraform", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *accessPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state accessPolicyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.UpdateAccessPolicy(ctx, state.ID.ValueString(), plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error updating access policy", err.Error())
		return
	}
	if err := plan.fromAPI(p); err != nil {
		resp.Diagnostics.AddError("Unexpected access policy", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *accessPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state accessPolicyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteAccessPolicy(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting access policy", err.Error())
	}
}

func (r *accessPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
