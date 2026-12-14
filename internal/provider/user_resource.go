package provider

import (
	"context"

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
	_ resource.ResourceWithConfigure   = &userResource{}
	_ resource.ResourceWithImportState = &userResource{}
)

type userResource struct {
	client *client.Client
}

type userModel struct {
	ID          types.String `tfsdk:"id"`
	UserName    types.String `tfsdk:"user_name"`
	GivenName   types.String `tfsdk:"given_name"`
	FamilyName  types.String `tfsdk:"family_name"`
	DisplayName types.String `tfsdk:"display_name"`
	Email       types.String `tfsdk:"email"`
	Active      types.Bool   `tfsdk:"active"`
	NotifyType  types.String `tfsdk:"notify_type"`
}

// NewUserResource returns the verify_user resource.
func NewUserResource() resource.Resource { return &userResource{} }

func (r *userResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (r *userResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A Cloud Directory user. The provider never sets or reads passwords: with `notify_type = \"EMAIL\"` " +
			"Verify emails the user a one-time password on creation.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "SCIM ID of the user.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"user_name": schema.StringAttribute{
				Description:   "Sign-in name. Changing it replaces the user.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"given_name":  schema.StringAttribute{Description: "Given (first) name.", Required: true},
			"family_name": schema.StringAttribute{Description: "Surname.", Required: true},
			"display_name": schema.StringAttribute{
				Description:   "Display name. Verify derives one when unset.",
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"email": schema.StringAttribute{Description: "Primary email address.", Required: true},
			"active": schema.BoolAttribute{
				Description: "Whether the user can sign in.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"notify_type": schema.StringAttribute{
				Description: "How Verify notifies the user on creation: `EMAIL` (sends a one-time password) or `NONE`. " +
					"Only used on creation.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("EMAIL"),
				Validators: []validator.String{stringvalidator.OneOf("EMAIL", "NONE")},
			},
		},
	}
}

func (r *userResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *userModel) toUser() client.User {
	return client.User{
		ID:          m.ID.ValueString(),
		UserName:    m.UserName.ValueString(),
		GivenName:   m.GivenName.ValueString(),
		FamilyName:  m.FamilyName.ValueString(),
		DisplayName: m.DisplayName.ValueString(),
		Email:       m.Email.ValueString(),
		Active:      m.Active.ValueBool(),
	}
}

func (m *userModel) fromUser(u *client.User) {
	m.ID = types.StringValue(u.ID)
	m.UserName = types.StringValue(u.UserName)
	m.GivenName = types.StringValue(u.GivenName)
	m.FamilyName = types.StringValue(u.FamilyName)
	m.DisplayName = types.StringValue(u.DisplayName)
	m.Email = types.StringValue(u.Email)
	m.Active = types.BoolValue(u.Active)
}

func (r *userResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	u, err := r.client.CreateUser(ctx, plan.toUser(), client.Notification{
		NotifyType:     plan.NotifyType.ValueString(),
		NotifyPassword: true,
	})
	if err != nil {
		resp.Diagnostics.AddError("Error creating user", err.Error())
		return
	}
	plan.fromUser(u)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *userResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	u, err := r.client.GetUser(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading user", err.Error())
		return
	}
	state.fromUser(u)
	if state.NotifyType.IsNull() {
		state.NotifyType = types.StringValue("EMAIL")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *userResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	u, err := r.client.UpdateUser(ctx, plan.toUser())
	if err != nil {
		resp.Diagnostics.AddError("Error updating user", err.Error())
		return
	}
	plan.fromUser(u)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *userResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteUser(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting user", err.Error())
	}
}

// ImportState accepts either a SCIM ID or a user name.
func (r *userResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if u, err := r.client.FindUserByUserName(ctx, req.ID); err == nil {
		id = u.ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
