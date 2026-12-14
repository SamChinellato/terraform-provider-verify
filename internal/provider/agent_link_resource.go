package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &agentLinkResource{}
	_ resource.ResourceWithImportState = &agentLinkResource{}
)

// The link is its own resource, not an attribute of the application, so that
// Terraform always removes it before deleting the agent: Verify refuses to
// delete an agent that still has linked applications, and Terraform orders a
// dependency's destroy before a dependent's in-place update.

type agentLinkResource struct {
	client *client.Client
}

type agentLinkModel struct {
	ID            types.String `tfsdk:"id"`
	AgentID       types.String `tfsdk:"agent_id"`
	ApplicationID types.String `tfsdk:"application_id"`
	Purposes      types.Set    `tfsdk:"purposes"`
}

// NewAgentLinkResource returns the verify_agent_application_link resource.
func NewAgentLinkResource() resource.Resource { return &agentLinkResource{} }

func (r *agentLinkResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_application_link"
}

func (r *agentLinkResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Links an OIDC application to an AI agent. The agent then lists the application among its OAuth " +
			"clients. An application can be linked to one agent.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "`<application_id>/<agent_id>`.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"agent_id": schema.StringAttribute{
				Description:   "ID of the agent, e.g. `verify_agent.x.id`.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"application_id": schema.StringAttribute{
				Description:   "ID of the application, e.g. `verify_oidc_application.x.id`.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"purposes": schema.SetAttribute{
				Description: "What the application is for. `agent_id` makes it the client the agent authenticates as, " +
					"so its tokens carry the agent ID as the subject. Leave empty for other linked applications, " +
					"such as a token exchange client.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, nil)),
			},
		},
	}
}

func (r *agentLinkResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// write links (agentID non-empty) or unlinks the application. When unlinking,
// it only touches an application still linked to expectAgent, so it never
// removes a link someone else made.
func (r *agentLinkResource) write(ctx context.Context, appID, agentID, expectAgent string, purposes []string) error {
	unlock := r.client.LockApplication(appID)
	defer unlock()
	doc, err := r.client.GetApplication(ctx, appID)
	if err != nil {
		return err
	}
	current, _ := agentLink(doc)
	if agentID == "" && current != expectAgent {
		return nil
	}
	if agentID != "" && current != "" && current != agentID && current != expectAgent {
		return fmt.Errorf("application %s is already linked to agent %s; an application can be linked to one agent", appID, current)
	}
	setAgentLink(doc, agentID, purposes)
	return r.client.UpdateApplication(ctx, appID, doc)
}

func (r *agentLinkResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentLinkModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var purposes []string
	resp.Diagnostics.Append(plan.Purposes.ElementsAs(ctx, &purposes, false)...)
	sort.Strings(purposes)
	if err := r.write(ctx, plan.ApplicationID.ValueString(), plan.AgentID.ValueString(), "", purposes); err != nil {
		resp.Diagnostics.AddError("Error linking application to agent", err.Error())
		return
	}
	plan.ID = types.StringValue(plan.ApplicationID.ValueString() + "/" + plan.AgentID.ValueString())
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *agentLinkResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentLinkModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	doc, err := r.client.GetApplication(ctx, state.ApplicationID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading application", err.Error())
		return
	}
	agentID, purposes := agentLink(doc)
	if agentID != state.AgentID.ValueString() {
		// Unlinked or relinked outside Terraform: plan to link again.
		resp.State.RemoveResource(ctx)
		return
	}
	state.Purposes = stringSet(purposes)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *agentLinkResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan agentLinkModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var purposes []string
	resp.Diagnostics.Append(plan.Purposes.ElementsAs(ctx, &purposes, false)...)
	sort.Strings(purposes)
	agentID := plan.AgentID.ValueString()
	if err := r.write(ctx, plan.ApplicationID.ValueString(), agentID, agentID, purposes); err != nil {
		resp.Diagnostics.AddError("Error updating agent link", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *agentLinkResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentLinkModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := r.write(ctx, state.ApplicationID.ValueString(), "", state.AgentID.ValueString(), nil)
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Error unlinking application from agent", err.Error())
	}
}

// ImportState takes "<application_id>/<agent_id>".
func (r *agentLinkResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	appID, agentID, ok := strings.Cut(req.ID, "/")
	if !ok || appID == "" || agentID == "" {
		resp.Diagnostics.AddError("Invalid import ID", "expected <application_id>/<agent_id>, got "+req.ID)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("application_id"), appID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("agent_id"), agentID)...)
}
