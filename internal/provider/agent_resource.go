package provider

import (
	"context"
	"errors"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &agentResource{}
	_ resource.ResourceWithImportState = &agentResource{}
)

type agentResource struct {
	client *client.Client
}

type agentModel struct {
	ID           types.String `tfsdk:"id"`
	DisplayName  types.String `tfsdk:"display_name"`
	Description  types.String `tfsdk:"description"`
	Status       types.String `tfsdk:"status"`
	Tags         types.Set    `tfsdk:"tags"`
	ExternalIDs  types.Set    `tfsdk:"external_ids"`
	Owners       types.Set    `tfsdk:"owners"`
	CreatedBy    types.String `tfsdk:"created_by"`
	OAuthClients types.List   `tfsdk:"oauth_clients"`
}

var oauthClientAttrTypes = map[string]attr.Type{
	"client_id":      types.StringType,
	"application_id": types.StringType,
	"name":           types.StringType,
	"purposes":       types.SetType{ElemType: types.StringType},
}

// NewAgentResource returns the verify_agent resource.
func NewAgentResource() resource.Resource { return &agentResource{} }

func (r *agentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent"
}

func (r *agentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	emptySet := setdefault.StaticValue(types.SetValueMust(types.StringType, nil))

	resp.Schema = schema.Schema{
		Description: "An AI agent identity in the Verify agent registry. Link applications to it with " +
			"`verify_agent_application_link`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Agent ID. Tokens issued to the agent's identity application carry it as the subject.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"display_name": schema.StringAttribute{
				Description: "Agent name, unique within the tenant.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthBetween(1, 255)},
			},
			"description": schema.StringAttribute{
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{stringvalidator.LengthAtMost(1024)},
			},
			"status": schema.StringAttribute{
				Description: "`ACTIVE`, `SUSPENDED` or `UNDER_REVIEW`. Verify creates agents as `UNDER_REVIEW`. " +
					"When set, the provider enforces it; when unset, status is left to the console, so an " +
					"administrator's approval is not reverted. Changing status needs the `manageAgentStatus` entitlement.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators: []validator.String{stringvalidator.OneOf(
					client.AgentStatusActive, client.AgentStatusSuspended, client.AgentStatusUnderReview)},
			},
			"tags": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptySet,
			},
			"external_ids": schema.SetAttribute{
				Description: "Identifiers from other systems, each unique within the tenant (at most 10).",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptySet,
			},
			"owners": schema.SetAttribute{
				Description: "Verify user IDs of the agent's owners.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptySet,
			},
			"created_by": schema.StringAttribute{
				Description:   "ID of the user or API client that created the agent.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"oauth_clients": schema.ListNestedAttribute{
				Description: "Applications linked to the agent.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"client_id":      schema.StringAttribute{Computed: true},
						"application_id": schema.StringAttribute{Computed: true},
						"name":           schema.StringAttribute{Computed: true},
						"purposes":       schema.SetAttribute{ElementType: types.StringType, Computed: true},
					},
				},
			},
		},
	}
}

func (r *agentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// toAgent converts a plan to an agent. status is only included when
// configured, so an unmanaged status is never changed.
func (m *agentModel) toAgent(ctx context.Context, statusConfigured bool, diags *diag.Diagnostics) client.Agent {
	a := client.Agent{
		ID:          m.ID.ValueString(),
		DisplayName: m.DisplayName.ValueString(),
		Description: m.Description.ValueString(),
	}
	if statusConfigured {
		a.Status = m.Status.ValueString()
	}
	diags.Append(m.Tags.ElementsAs(ctx, &a.Tags, false)...)
	diags.Append(m.ExternalIDs.ElementsAs(ctx, &a.ExternalIDs, false)...)
	diags.Append(m.Owners.ElementsAs(ctx, &a.Owners, false)...)
	return a
}

func (m *agentModel) fromAgent(a *client.Agent, diags *diag.Diagnostics) {
	m.ID = types.StringValue(a.ID)
	m.DisplayName = types.StringValue(a.DisplayName)
	m.Description = types.StringValue(a.Description)
	m.Status = types.StringValue(a.Status)
	m.Tags = stringSet(a.Tags)
	m.ExternalIDs = stringSet(a.ExternalIDs)
	m.Owners = stringSet(a.Owners)
	m.CreatedBy = types.StringValue(a.CreatedBy)

	objType := types.ObjectType{AttrTypes: oauthClientAttrTypes}
	elems := make([]attr.Value, 0, len(a.OAuthClients))
	for _, c := range a.OAuthClients {
		obj, d := types.ObjectValue(oauthClientAttrTypes, map[string]attr.Value{
			"client_id":      types.StringValue(c.ClientID),
			"application_id": types.StringValue(c.ApplicationID),
			"name":           types.StringValue(c.Name),
			"purposes":       stringSet(c.Purposes),
		})
		diags.Append(d...)
		elems = append(elems, obj)
	}
	l, d := types.ListValue(objType, elems)
	diags.Append(d...)
	m.OAuthClients = l
}

func statusConfigured(ctx context.Context, cfg interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}) bool {
	var s types.String
	cfg.GetAttribute(ctx, path.Root("status"), &s)
	return !s.IsNull()
}

func (r *agentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	want := plan.toAgent(ctx, statusConfigured(ctx, req.Config), &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.client.CreateAgent(ctx, want)
	if err != nil {
		resp.Diagnostics.AddError("Error creating agent", err.Error())
		return
	}
	plan.fromAgent(a, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *agentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.client.GetAgent(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading agent", err.Error())
		return
	}
	state.fromAgent(a, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *agentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state agentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	want := plan.toAgent(ctx, statusConfigured(ctx, req.Config), &resp.Diagnostics)
	current := state.toAgent(ctx, true, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.client.UpdateAgent(ctx, current, want)
	if err != nil {
		resp.Diagnostics.AddError("Error updating agent", err.Error())
		return
	}
	plan.fromAgent(a, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *agentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := r.client.DeleteAgent(ctx, state.ID.ValueString())
	var apiErr *client.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
		resp.Diagnostics.AddError("Agent still has linked applications",
			"Verify won't delete an agent while applications are linked to it. Links managed with "+
				"verify_agent_application_link are removed first automatically; this one was probably made "+
				"in the console. Unlink it there, then apply again.\n\n"+err.Error())
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error deleting agent", err.Error())
	}
}

// ImportState accepts either an agent ID or a display name.
func (r *agentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if a, err := r.client.FindAgentByName(ctx, req.ID); err == nil {
		id = a.ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
