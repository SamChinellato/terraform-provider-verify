package provider

import (
	"context"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &groupResource{}
	_ resource.ResourceWithImportState = &groupResource{}
)

type groupResource struct {
	client *client.Client
}

type groupModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Members     types.Set    `tfsdk:"members"`
}

// NewGroupResource returns the verify_group resource.
func NewGroupResource() resource.Resource { return &groupResource{} }

func (r *groupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func (r *groupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A Cloud Directory group. The resource owns the full member list: members added outside " +
			"Terraform are removed on the next apply.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "SCIM ID of the group. This is the value Verify puts in the `groupIds` attribute.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Description: "Group display name. Policies usually match on this, so keep it stable.",
				Required:    true,
			},
			"description": schema.StringAttribute{
				Description: "Group description.",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
			},
			"members": schema.SetAttribute{
				Description: "IDs of users that are direct members, e.g. `[verify_user.claire.id]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, nil)),
			},
		},
	}
}

func (r *groupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *groupModel) toGroup(ctx context.Context) (client.Group, bool) {
	var members []string
	if diags := m.Members.ElementsAs(ctx, &members, false); diags.HasError() {
		return client.Group{}, false
	}
	sort.Strings(members)
	return client.Group{
		ID:          m.ID.ValueString(),
		DisplayName: m.Name.ValueString(),
		Description: m.Description.ValueString(),
		Members:     members,
	}, true
}

func (m *groupModel) fromGroup(g *client.Group) {
	m.ID = types.StringValue(g.ID)
	m.Name = types.StringValue(g.DisplayName)
	m.Description = types.StringValue(g.Description)
	m.Members = stringSet(g.Members)
}

func (r *groupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	g, ok := plan.toGroup(ctx)
	if !ok {
		resp.Diagnostics.AddError("Invalid members", "members must be a set of strings")
		return
	}
	created, err := r.client.CreateGroup(ctx, g)
	if err != nil {
		resp.Diagnostics.AddError("Error creating group", err.Error())
		return
	}
	plan.fromGroup(created)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *groupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	g, err := r.client.GetGroup(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading group", err.Error())
		return
	}
	state.fromGroup(g)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *groupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	want, ok1 := plan.toGroup(ctx)
	current, ok2 := state.toGroup(ctx)
	if !ok1 || !ok2 {
		resp.Diagnostics.AddError("Invalid members", "members must be a set of strings")
		return
	}
	updated, err := r.client.UpdateGroup(ctx, current, want)
	if err != nil {
		resp.Diagnostics.AddError("Error updating group", err.Error())
		return
	}
	plan.fromGroup(updated)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *groupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteGroup(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting group", err.Error())
	}
}

// ImportState accepts either a SCIM ID or a group name.
func (r *groupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if g, err := r.client.FindGroupByName(ctx, req.ID); err == nil {
		id = g.ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

func stringSet(values []string) types.Set {
	elems := make([]types.String, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	s, _ := types.SetValueFrom(context.Background(), types.StringType, elems)
	return s
}
