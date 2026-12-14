package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &applicationAccessResource{}
	_ resource.ResourceWithImportState = &applicationAccessResource{}
)

type applicationAccessResource struct {
	client *client.Client
}

type applicationAccessModel struct {
	ID            types.String `tfsdk:"id"`
	ApplicationID types.String `tfsdk:"application_id"`
	AllUsers      types.Bool   `tfsdk:"all_users"`
	RequestAccess types.Bool   `tfsdk:"request_access"`
	Users         types.Set    `tfsdk:"users"`
	Groups        types.Set    `tfsdk:"groups"`
}

// NewApplicationAccessResource returns the verify_application_access resource.
func NewApplicationAccessResource() resource.Resource { return &applicationAccessResource{} }

func (r *applicationAccessResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application_access"
}

func (r *applicationAccessResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Who may use an application (the application's Entitlements tab). The resource owns the " +
			"application's direct user and group assignments. Deleting it turns automatic access and access " +
			"requests off and removes those assignments.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Same as application_id.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"application_id": schema.StringAttribute{
				Description:   "ID of the application.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"all_users": schema.BoolAttribute{
				Description: "Automatic access for all users and groups.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
			},
			"request_access": schema.BoolAttribute{
				Description: "Let users request access to the application.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
			},
			"users": schema.SetAttribute{
				Description: "IDs of users given access directly.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, nil)),
			},
			"groups": schema.SetAttribute{
				Description: "IDs of groups whose members are given access, e.g. `[verify_group.analysts.id]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, nil)),
			},
		},
	}
}

func (r *applicationAccessResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// write brings the application's access in line with m: the flags, and
// exactly the users and groups listed.
func (r *applicationAccessResource) write(ctx context.Context, m *applicationAccessModel) error {
	appID := m.ApplicationID.ValueString()
	want := map[string]string{} // subject ID -> type
	var users, groups []string
	m.Users.ElementsAs(ctx, &users, false)
	m.Groups.ElementsAs(ctx, &groups, false)
	for _, u := range users {
		want[u] = client.SubjectUser
	}
	for _, g := range groups {
		want[g] = client.SubjectGroup
	}

	current, err := r.client.GetApplicationAccess(ctx, appID)
	if err != nil {
		return err
	}
	ch := client.AccessChange{BirthRightAccess: m.AllUsers.ValueBool(), RequestAccess: m.RequestAccess.ValueBool()}
	have := map[string]bool{}
	for _, a := range current.Assignments {
		if want[a.SubjectID] == a.SubjectType {
			have[a.SubjectID] = true
		} else {
			ch.Remove = append(ch.Remove, a.ID)
		}
	}
	for id, typ := range want {
		if !have[id] {
			ch.Add = append(ch.Add, client.AccessAssignment{SubjectID: id, SubjectType: typ})
		}
	}
	if err := r.client.SetApplicationAccess(ctx, appID, ch); err != nil {
		return err
	}
	return r.read(ctx, m)
}

func (r *applicationAccessResource) read(ctx context.Context, m *applicationAccessModel) error {
	a, err := r.client.GetApplicationAccess(ctx, m.ApplicationID.ValueString())
	if err != nil {
		return err
	}
	var users, groups []string
	for _, as := range a.Assignments {
		switch as.SubjectType {
		case client.SubjectUser:
			users = append(users, as.SubjectID)
		case client.SubjectGroup:
			groups = append(groups, as.SubjectID)
		}
	}
	m.ID = m.ApplicationID
	m.AllUsers = types.BoolValue(a.BirthRightAccess)
	m.RequestAccess = types.BoolValue(a.RequestAccess)
	m.Users = stringSet(users)
	m.Groups = stringSet(groups)
	return nil
}

func (r *applicationAccessResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan applicationAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.write(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Error setting application access", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *applicationAccessResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state applicationAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := r.read(ctx, &state)
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading application access", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *applicationAccessResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan applicationAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.write(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Error setting application access", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *applicationAccessResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state applicationAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	appID := state.ApplicationID.ValueString()
	current, err := r.client.GetApplicationAccess(ctx, appID)
	if client.IsNotFound(err) {
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading application access", err.Error())
		return
	}
	var ch client.AccessChange
	for _, a := range current.Assignments {
		ch.Remove = append(ch.Remove, a.ID)
	}
	err = r.client.SetApplicationAccess(ctx, appID, ch)
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Error removing application access", err.Error())
	}
}

func (r *applicationAccessResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("application_id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}
