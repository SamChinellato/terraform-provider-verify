package provider

import (
	"context"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/defaults"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// Optional groups of OIDC application settings. Each is a nested attribute
// that is managed only when set: when it is left out of the configuration,
// the provider neither writes nor reports those settings, so configuration
// made in the console is kept.

type accessPolicyModel struct {
	ID         types.String `tfsdk:"id"`
	GrantTypes types.Set    `tfsdk:"grant_types"`
}

type clientGroupsModel struct {
	TokenExchange types.Set `tfsdk:"token_exchange"`
	Introspect    types.Set `tfsdk:"introspect"`
}

type tokenExchangeModel struct {
	SubjectTokenTypes   types.Set    `tfsdk:"subject_token_types"`
	ActorTokenTypes     types.Set    `tfsdk:"actor_token_types"`
	RequestedTokenTypes types.Set    `tfsdk:"requested_token_types"`
	ActorTokenRequired  types.Bool   `tfsdk:"actor_token_required"`
	SkipDefaultMayAct   types.Bool   `tfsdk:"skip_default_may_act_validation"`
	ActorCriteria       types.String `tfsdk:"actor_criteria"`
}

type authDetailsModel struct {
	Types         types.List `tfsdk:"types"`
	Restrict      types.Bool `tfsdk:"restrict"`
	IgnoreUnknown types.Bool `tfsdk:"ignore_unknown"`
}

type authDetailTypeModel struct {
	Type         types.String `tfsdk:"type"`
	FilterOption types.String `tfsdk:"filter_option"`
}

type cibaModel struct {
	DeliveryMode     types.String `tfsdk:"delivery_mode"`
	UserAuthChannels types.Set    `tfsdk:"user_auth_channels"`
	SupportUserCode  types.Bool   `tfsdk:"support_user_code"`
	ProximityCheck   types.String `tfsdk:"proximity_check"`
}

var (
	stringSetType = types.SetType{ElemType: types.StringType}

	accessPolicyAttrTypes = map[string]attr.Type{"id": types.StringType, "grant_types": stringSetType}
	clientGroupsAttrTypes = map[string]attr.Type{"token_exchange": stringSetType, "introspect": stringSetType}
	tokenExchangeAttrType = map[string]attr.Type{
		"subject_token_types":             stringSetType,
		"actor_token_types":               stringSetType,
		"requested_token_types":           stringSetType,
		"actor_token_required":            types.BoolType,
		"skip_default_may_act_validation": types.BoolType,
		"actor_criteria":                  types.StringType,
	}
	authDetailTypeAttrTypes = map[string]attr.Type{"type": types.StringType, "filter_option": types.StringType}
	authDetailsAttrTypes    = map[string]attr.Type{
		"types":          types.ListType{ElemType: types.ObjectType{AttrTypes: authDetailTypeAttrTypes}},
		"restrict":       types.BoolType,
		"ignore_unknown": types.BoolType,
	}
	cibaAttrTypes = map[string]attr.Type{
		"delivery_mode":      types.StringType,
		"user_auth_channels": stringSetType,
		"support_user_code":  types.BoolType,
		"proximity_check":    types.StringType,
	}
)

func emptyStringSet() defaults.Set {
	return setdefault.StaticValue(types.SetValueMust(types.StringType, nil))
}

func accessTokenTypeDefault() defaults.Set {
	return setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{types.StringValue(accessTokenType)}))
}

func optionalBlockAttributes() map[string]schema.Attribute {
	policyGrants := append(grantTypeNames(), "refresh_token")
	sort.Strings(policyGrants)

	return map[string]schema.Attribute{
		"access_policy": schema.SingleNestedAttribute{
			Description: "Access policy applied at sign-in, and optionally to API grants such as token exchange. " +
				"Leave out to keep the policy set in the console.",
			Optional: true,
			Attributes: map[string]schema.Attribute{
				"id": schema.StringAttribute{
					Description: "Policy ID, e.g. from the `verify_access_policy` data source.",
					Required:    true,
				},
				"grant_types": schema.SetAttribute{
					Description: "API grants the policy also applies to: " + joinNames(policyGrants) + ".",
					ElementType: types.StringType,
					Optional:    true,
					Computed:    true,
					Default:     emptyStringSet(),
					Validators:  []validator.Set{setvalidator.ValueStringsAre(stringvalidator.OneOf(policyGrants...))},
				},
			},
		},
		"client_groups": schema.SingleNestedAttribute{
			Description: "Labels shared with other clients. Clients with a common token exchange group can exchange " +
				"each other's tokens; a common introspection group lets them introspect each other's tokens.",
			Optional: true,
			Attributes: map[string]schema.Attribute{
				"token_exchange": schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: emptyStringSet()},
				"introspect":     schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: emptyStringSet()},
			},
		},
		"introspect_authorization": schema.StringAttribute{
			Description: "Which clients may introspect this client's tokens: `self`, `any` or `app`. " +
				"Leave out to keep the current setting.",
			Optional:   true,
			Validators: []validator.String{stringvalidator.OneOf("self", "any", "app")},
		},
		"token_exchange": schema.SingleNestedAttribute{
			Description: "Token exchange (RFC 8693) settings. Leave out to keep the current settings; when " +
				"`token_exchange` is a grant type and these are unset, access tokens are accepted and issued.",
			Optional: true,
			Attributes: map[string]schema.Attribute{
				"subject_token_types":   schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: accessTokenTypeDefault()},
				"actor_token_types":     schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: accessTokenTypeDefault()},
				"requested_token_types": schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: accessTokenTypeDefault()},
				"actor_token_required": schema.BoolAttribute{
					Description: "Require an actor token, e.g. the agent's own token in an on-behalf-of exchange.",
					Optional:    true, Computed: true, Default: booldefault.StaticBool(false),
				},
				"skip_default_may_act_validation": schema.BoolAttribute{
					Description: "Skip checking the actor against the subject token's `may_act` claim. Use with `actor_criteria`.",
					Optional:    true, Computed: true, Default: booldefault.StaticBool(false),
				},
				"actor_criteria": schema.StringAttribute{
					Description: "CEL expression the actor must satisfy.",
					Optional:    true, Computed: true, Default: stringdefault.StaticString(""),
				},
			},
		},
		"authorization_details": schema.SingleNestedAttribute{
			Description: "Rich authorization request (RFC 9396) detail types the client may use. " +
				"Leave out to keep the current settings.",
			Optional: true,
			Attributes: map[string]schema.Attribute{
				"types": schema.ListNestedAttribute{
					Optional: true,
					Computed: true,
					Default:  listdefault.StaticValue(types.ListValueMust(types.ObjectType{AttrTypes: authDetailTypeAttrTypes}, nil)),
					NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{Description: "Detail type, e.g. `vault:path_access`.", Required: true},
						"filter_option": schema.StringAttribute{
							Optional: true, Computed: true, Default: stringdefault.StaticString("none"),
						},
					}},
				},
				"restrict": schema.BoolAttribute{
					Description: "Only allow the listed types.",
					Optional:    true, Computed: true, Default: booldefault.StaticBool(true),
				},
				"ignore_unknown": schema.BoolAttribute{
					Description: "Ignore unlisted types instead of rejecting the request.",
					Optional:    true, Computed: true, Default: booldefault.StaticBool(true),
				},
			},
		},
		"ciba": schema.SingleNestedAttribute{
			Description: "Client-initiated backchannel authentication: the user approves on another device, e.g. " +
				"with a push notification. Also add `ciba` to `grant_types`. Leave out to keep the current settings.",
			Optional: true,
			Attributes: map[string]schema.Attribute{
				"delivery_mode": schema.StringAttribute{
					Description: "How the client learns the result. Only `poll` has been tested.",
					Optional:    true, Computed: true, Default: stringdefault.StaticString("poll"),
				},
				"user_auth_channels": schema.SetAttribute{
					Description: "How the user is asked to approve, e.g. `push`, `email`.",
					ElementType: types.StringType, Optional: true, Computed: true,
					Default: setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{types.StringValue("push")})),
				},
				"support_user_code": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
				"proximity_check": schema.StringAttribute{
					Optional: true, Computed: true, Default: stringdefault.StaticString("disabled"),
				},
			},
		},
	}
}

func joinNames(names []string) string {
	out := ""
	for i, n := range names {
		if i > 0 {
			out += ", "
		}
		out += "`" + n + "`"
	}
	return out
}

func setStrings(ctx context.Context, s types.Set, diags *diag.Diagnostics) []string {
	var out []string
	diags.Append(s.ElementsAs(ctx, &out, false)...)
	sort.Strings(out)
	return out
}

// optionalToSpec copies the optional blocks that are set into the spec.
func optionalToSpec(ctx context.Context, m *oidcApplicationModel, s *oidcSpec, diags *diag.Diagnostics) {
	opts := basetypes.ObjectAsOptions{}
	if !m.AccessPolicy.IsNull() && !m.AccessPolicy.IsUnknown() {
		var p accessPolicyModel
		diags.Append(m.AccessPolicy.As(ctx, &p, opts)...)
		s.AccessPolicy = &accessPolicySpec{ID: p.ID.ValueString(), GrantTypes: setStrings(ctx, p.GrantTypes, diags)}
	}
	if !m.ClientGroups.IsNull() && !m.ClientGroups.IsUnknown() {
		var g clientGroupsModel
		diags.Append(m.ClientGroups.As(ctx, &g, opts)...)
		s.ClientGroups = &clientGroupsSpec{TokenExchange: setStrings(ctx, g.TokenExchange, diags), Introspect: setStrings(ctx, g.Introspect, diags)}
	}
	s.IntrospectBy = m.IntrospectAuthorization.ValueString()
	if !m.TokenExchange.IsNull() && !m.TokenExchange.IsUnknown() {
		var t tokenExchangeModel
		diags.Append(m.TokenExchange.As(ctx, &t, opts)...)
		s.TokenExchange = &tokenExchangeSpec{
			SubjectTokenTypes:   setStrings(ctx, t.SubjectTokenTypes, diags),
			ActorTokenTypes:     setStrings(ctx, t.ActorTokenTypes, diags),
			RequestedTokenTypes: setStrings(ctx, t.RequestedTokenTypes, diags),
			ActorTokenRequired:  t.ActorTokenRequired.ValueBool(),
			SkipDefaultMayAct:   t.SkipDefaultMayAct.ValueBool(),
			ActorCriteria:       t.ActorCriteria.ValueString(),
		}
	}
	if !m.AuthorizationDetails.IsNull() && !m.AuthorizationDetails.IsUnknown() {
		var a authDetailsModel
		diags.Append(m.AuthorizationDetails.As(ctx, &a, opts)...)
		var types []authDetailTypeModel
		diags.Append(a.Types.ElementsAs(ctx, &types, false)...)
		s.AuthDetails = &authDetailsSpec{Restrict: a.Restrict.ValueBool(), IgnoreUnknown: a.IgnoreUnknown.ValueBool(), Types: []authDetailType{}}
		for _, t := range types {
			s.AuthDetails.Types = append(s.AuthDetails.Types, authDetailType{Type: t.Type.ValueString(), FilterOption: t.FilterOption.ValueString()})
		}
	}
	if !m.CIBA.IsNull() && !m.CIBA.IsUnknown() {
		var c cibaModel
		diags.Append(m.CIBA.As(ctx, &c, opts)...)
		s.CIBA = &cibaSpec{
			DeliveryMode:     c.DeliveryMode.ValueString(),
			UserAuthChannels: setStrings(ctx, c.UserAuthChannels, diags),
			SupportUserCode:  c.SupportUserCode.ValueBool(),
			ProximityCheck:   c.ProximityCheck.ValueString(),
		}
	}
}

// optionalFromSpec reports the optional blocks that are managed (non-null in
// m) from a spec read from Verify, leaving unmanaged blocks null.
func optionalFromSpec(ctx context.Context, s *oidcSpec, m *oidcApplicationModel, diags *diag.Diagnostics) {
	set := func(target *types.Object, attrTypes map[string]attr.Type, value any) {
		if target.IsNull() {
			return
		}
		v, d := types.ObjectValueFrom(ctx, attrTypes, value)
		diags.Append(d...)
		*target = v
	}
	set(&m.AccessPolicy, accessPolicyAttrTypes, accessPolicyModel{
		ID:         types.StringValue(s.AccessPolicy.ID),
		GrantTypes: stringSet(s.AccessPolicy.GrantTypes),
	})
	set(&m.ClientGroups, clientGroupsAttrTypes, clientGroupsModel{
		TokenExchange: stringSet(s.ClientGroups.TokenExchange),
		Introspect:    stringSet(s.ClientGroups.Introspect),
	})
	if !m.IntrospectAuthorization.IsNull() {
		m.IntrospectAuthorization = types.StringValue(s.IntrospectBy)
	}
	t := s.TokenExchange
	set(&m.TokenExchange, tokenExchangeAttrType, tokenExchangeModel{
		SubjectTokenTypes:   stringSet(t.SubjectTokenTypes),
		ActorTokenTypes:     stringSet(t.ActorTokenTypes),
		RequestedTokenTypes: stringSet(t.RequestedTokenTypes),
		ActorTokenRequired:  types.BoolValue(t.ActorTokenRequired),
		SkipDefaultMayAct:   types.BoolValue(t.SkipDefaultMayAct),
		ActorCriteria:       types.StringValue(t.ActorCriteria),
	})
	a := s.AuthDetails
	typeElems := make([]attr.Value, 0, len(a.Types))
	for _, dt := range a.Types {
		o, d := types.ObjectValue(authDetailTypeAttrTypes, map[string]attr.Value{
			"type": types.StringValue(dt.Type), "filter_option": types.StringValue(dt.FilterOption),
		})
		diags.Append(d...)
		typeElems = append(typeElems, o)
	}
	typeList, d := types.ListValue(types.ObjectType{AttrTypes: authDetailTypeAttrTypes}, typeElems)
	diags.Append(d...)
	set(&m.AuthorizationDetails, authDetailsAttrTypes, authDetailsModel{
		Types: typeList, Restrict: types.BoolValue(a.Restrict), IgnoreUnknown: types.BoolValue(a.IgnoreUnknown),
	})
	c := s.CIBA
	set(&m.CIBA, cibaAttrTypes, cibaModel{
		DeliveryMode:     types.StringValue(c.DeliveryMode),
		UserAuthChannels: stringSet(c.UserAuthChannels),
		SupportUserCode:  types.BoolValue(c.SupportUserCode),
		ProximityCheck:   types.StringValue(c.ProximityCheck),
	})
}
