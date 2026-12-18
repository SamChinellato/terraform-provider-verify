package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

// keepJSON returns the configured JSON text when it is the same document Verify returned, so
// formatting never shows as drift.
func keepJSON(configured types.String, got string) types.String {
	a, err1 := canonicalJSON(configured.ValueString())
	b, err2 := canonicalJSON(got)
	if err1 == nil && err2 == nil && a == b {
		return configured
	}
	return types.StringValue(got)
}

// =========================================================================================
// verify_playbook
// =========================================================================================

var (
	_ resource.ResourceWithConfigure   = &playbookResource{}
	_ resource.ResourceWithImportState = &playbookResource{}
)

type playbookResource struct{ client *client.Client }

type playbookModel struct {
	ID          types.String `tfsdk:"id"`
	Reference   types.String `tfsdk:"reference"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Model       types.String `tfsdk:"model"`
	Status      types.String `tfsdk:"status"`
}

// NewPlaybookResource returns the verify_playbook resource.
func NewPlaybookResource() resource.Resource { return &playbookResource{} }

func (r *playbookResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_playbook"
}

func (r *playbookResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "An event-driven playbook (workflow model of type event), e.g. the response to a shared " +
			"signals event. Created and published; updates keep it deployed. Needs manageFlows.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"reference": schema.StringAttribute{
				Description:   "Stable key event types use to call the playbook (workflowId). Changing it replaces the playbook.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`), "must be snake_case")},
			},
			"name": schema.StringAttribute{
				Description: "Display name. Letters, digits and underscores only (Verify refuses others).",
				Required:    true,
				Validators:  []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^[A-Za-z0-9_]{1,100}$`), "letters, digits and _ only")},
			},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
			"model": schema.StringAttribute{
				Description: "The workflow model as JSON (`jsonencode({ model = [...nodes], propertiesSchemaVersion = \"5.2\" })`). Node `input` and `output` are JSON values, not strings.",
				Required:    true,
				Validators:  []validator.String{jsonValidator{}},
			},
			"status": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		},
	}
}

func (r *playbookResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *playbookModel) toAPI() client.Playbook {
	return client.Playbook{Reference: m.Reference.ValueString(), Name: m.Name.ValueString(), Description: m.Description.ValueString(), Model: m.Model.ValueString()}
}

// fromAPI keeps the configured model when Verify's copy is the same document apart from what
// Verify normalises itself: it adds `reference`, and turns propertiesSchemaVersion "5.2" into the
// number 5.2. Neither is drift.
func (m *playbookModel) fromAPI(p *client.Playbook) {
	m.ID = types.StringValue(p.ID)
	m.Reference = types.StringValue(p.Reference)
	m.Name = types.StringValue(p.Name)
	m.Description = types.StringValue(p.Description)
	m.Status = types.StringValue(p.Status)
	got := normalisePlaybookModel(withoutKey(p.Model, "reference"))
	if !m.Model.IsNull() && !m.Model.IsUnknown() && normalisePlaybookModel(m.Model.ValueString()) == got {
		return
	}
	// No configured text to keep (import, or a real change): report the normalised form, which is
	// what jsonencode() of a config with propertiesSchemaVersion = "5.2" produces.
	m.Model = types.StringValue(got)
}

// normalisePlaybookModel returns a canonical form for comparison: sorted keys and
// propertiesSchemaVersion as a string.
func normalisePlaybookModel(doc string) string {
	var v map[string]any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		return doc
	}
	if psv, ok := v["propertiesSchemaVersion"]; ok {
		v["propertiesSchemaVersion"] = fmt.Sprint(psv)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return doc
	}
	return string(b)
}

func (r *playbookResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan playbookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.CreatePlaybook(ctx, plan.toAPI())
	if err != nil {
		resp.Diagnostics.AddError("Error creating playbook", err.Error())
		return
	}
	plan.fromAPI(p)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *playbookResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state playbookModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.GetPlaybook(ctx, state.Reference.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading playbook", err.Error())
		return
	}
	state.fromAPI(p)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *playbookResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan playbookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := r.client.UpdatePlaybook(ctx, plan.toAPI())
	if err != nil {
		resp.Diagnostics.AddError("Error updating playbook", err.Error())
		return
	}
	plan.fromAPI(p)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *playbookResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state playbookModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeletePlaybook(ctx, state.Reference.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting playbook", err.Error())
	}
}

// ImportState takes the playbook reference.
func (r *playbookResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("reference"), req, resp)
}

// =========================================================================================
// verify_event_type
// =========================================================================================

var (
	_ resource.ResourceWithConfigure   = &eventTypeResource{}
	_ resource.ResourceWithImportState = &eventTypeResource{}
)

type eventTypeResource struct{ client *client.Client }

type eventTypeModel struct {
	ID          types.String `tfsdk:"id"`
	URI         types.String `tfsdk:"uri"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Schema      types.String `tfsdk:"schema"`
	Playbooks   types.List   `tfsdk:"playbooks"`
}

// NewEventTypeResource returns the verify_event_type resource.
func NewEventTypeResource() resource.Resource { return &eventTypeResource{} }

func (r *eventTypeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_event_type"
}

func (r *eventTypeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A custom shared signals (SSF) event type, with the JSON Schema events must match and the " +
			"playbooks Verify runs when one arrives. Needs manageEventTypes.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"uri": schema.StringAttribute{
				Description:   "Event type URI, e.g. `urn:example:agent:dangerous_action`. Changing it replaces the event type.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^(urn:|https://)\S+$`), "must be a URN or https URI")},
			},
			"name":        schema.StringAttribute{Required: true},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
			"schema": schema.StringAttribute{
				Description: "JSON Schema (as a string) the event payload must match.",
				Required:    true,
				Validators:  []validator.String{jsonValidator{}},
			},
			"playbooks": schema.ListAttribute{
				Description: "Playbook references (verify_playbook.x.reference) to run on each event, in order.",
				ElementType: types.StringType, Optional: true, Computed: true,
				Default: listdefault.StaticValue(types.ListValueMust(types.StringType, nil)),
			},
		},
	}
}

func (r *eventTypeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *eventTypeModel) toAPI(ctx context.Context) client.EventType {
	var pbs []string
	m.Playbooks.ElementsAs(ctx, &pbs, false)
	return client.EventType{URI: m.URI.ValueString(), Name: m.Name.ValueString(), Description: m.Description.ValueString(), Schema: m.Schema.ValueString(), Playbooks: pbs}
}

func (m *eventTypeModel) fromAPI(e *client.EventType) {
	m.ID = types.StringValue(e.ID)
	m.URI = types.StringValue(e.URI)
	m.Name = types.StringValue(e.Name)
	m.Description = types.StringValue(e.Description)
	m.Schema = keepJSON(m.Schema, e.Schema)
	m.Playbooks, _ = types.ListValueFrom(context.Background(), types.StringType, nonNil(e.Playbooks))
}

func (r *eventTypeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan eventTypeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	e, err := r.client.CreateEventType(ctx, plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error creating event type", err.Error())
		return
	}
	plan.fromAPI(e)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *eventTypeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state eventTypeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	e, err := r.client.GetEventType(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading event type", err.Error())
		return
	}
	state.fromAPI(e)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *eventTypeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state eventTypeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	e, err := r.client.UpdateEventType(ctx, state.ID.ValueString(), plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error updating event type", err.Error())
		return
	}
	plan.fromAPI(e)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *eventTypeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state eventTypeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteEventType(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting event type", err.Error())
	}
}

// ImportState accepts the event type URI or its eventId.
func (r *eventTypeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if e, err := r.client.FindEventTypeByURI(ctx, req.ID); err == nil {
		id = e.ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

// =========================================================================================
// verify_keyservice_secret
// =========================================================================================

var _ resource.ResourceWithConfigure = &secretResource{}

type secretResource struct{ client *client.Client }

type secretModel struct {
	ID             types.String `tfsdk:"id"`
	Group          types.String `tfsdk:"group"`
	Name           types.String `tfsdk:"name"`
	Description    types.String `tfsdk:"description"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int64  `tfsdk:"value_wo_version"`
}

// NewSecretResource returns the verify_keyservice_secret resource.
func NewSecretResource() resource.Resource { return &secretResource{} }

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_keyservice_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A static secret in Verify's key service (e.g. a client secret a receiver stream uses). The " +
			"value is write-only: it is never stored in state, and Verify never returns it. Bump " +
			"`value_wo_version` to send a new value. Needs manageSecrets.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"group": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString("default"),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^[a-zA-Z0-9_]{2,100}$`), "letters, digits and _ only")},
			},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
			"value_wo": schema.StringAttribute{
				Description: "The secret value. Write-only (Terraform 1.11+): never stored in state or plan.",
				Required:    true, WriteOnly: true, Sensitive: true,
			},
			"value_wo_version": schema.Int64Attribute{
				Description: "Change this to send a new value_wo.",
				Optional:    true, Computed: true, Default: int64default.StaticInt64(1),
			},
		},
	}
}

func (r *secretResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan secretModel
	var value types.String
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_wo"), &value)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s := client.Secret{Group: plan.Group.ValueString(), Name: plan.Name.ValueString(), Description: plan.Description.ValueString(), Value: value.ValueString()}
	if err := r.client.CreateSecret(ctx, s); err != nil {
		resp.Diagnostics.AddError("Error creating secret", err.Error())
		return
	}
	plan.ID = types.StringValue(s.Group + "/" + s.Name)
	plan.ValueWO = types.StringNull()
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state secretModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s, err := r.client.GetSecret(ctx, state.Group.ValueString(), state.Name.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading secret", err.Error())
		return
	}
	state.Description = types.StringValue(s.Description)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan secretModel
	var value types.String
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_wo"), &value)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s := client.Secret{Group: plan.Group.ValueString(), Name: plan.Name.ValueString(), Description: plan.Description.ValueString(), Value: value.ValueString()}
	if err := r.client.UpdateSecret(ctx, s); err != nil {
		resp.Diagnostics.AddError("Error updating secret", err.Error())
		return
	}
	plan.ValueWO = types.StringNull()
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *secretResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state secretModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteSecret(ctx, state.Group.ValueString(), state.Name.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting secret", err.Error())
	}
}

// =========================================================================================
// verify_signal_stream
// =========================================================================================

var (
	_ resource.ResourceWithConfigure   = &signalStreamResource{}
	_ resource.ResourceWithImportState = &signalStreamResource{}
)

type signalStreamResource struct{ client *client.Client }

type signalStreamModel struct {
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Description     types.String `tfsdk:"description"`
	MetadataURL     types.String `tfsdk:"metadata_url"`
	ClientID        types.String `tfsdk:"client_id"`
	SecretGroup     types.String `tfsdk:"client_secret_group"`
	SecretName      types.String `tfsdk:"client_secret_name"`
	TokenDiscovery  types.String `tfsdk:"token_discovery_url"`
	EventsRequested types.List   `tfsdk:"events_requested"`
	Status          types.String `tfsdk:"status"`
	PushEndpoint    types.String `tfsdk:"push_endpoint"`
}

// NewSignalStreamResource returns the verify_signal_stream resource.
func NewSignalStreamResource() resource.Resource { return &signalStreamResource{} }

func (r *signalStreamResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_signal_stream"
}

func (r *signalStreamResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "An SSF receiver stream (push delivery) from a shared signals transmitter, e.g. IBM Verify " +
			"Antenna. On create Verify contacts the transmitter to set the stream up, so the transmitter must be " +
			"reachable. Needs manageSsfReceiverStream.",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name":        schema.StringAttribute{Required: true},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
			"metadata_url": schema.StringAttribute{
				Description: "The transmitter's SSF configuration URL (https://<host>/.well-known/ssf-configuration).",
				Required:    true,
				Validators:  []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^https://`), "must be https")},
			},
			"client_id":           schema.StringAttribute{Description: "OAuth client the receiver uses to call the transmitter.", Required: true},
			"client_secret_group": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("default")},
			"client_secret_name":  schema.StringAttribute{Description: "verify_keyservice_secret holding the client secret.", Required: true},
			"token_discovery_url": schema.StringAttribute{Description: "OIDC discovery URL of the issuer that mints the client's token.", Required: true},
			"events_requested": schema.ListAttribute{
				Description: "Event type URIs to receive.", ElementType: types.StringType, Required: true,
			},
			"status":        schema.StringAttribute{Computed: true},
			"push_endpoint": schema.StringAttribute{Description: "Where the transmitter pushes events (set by Verify).", Computed: true},
		},
	}
}

func (r *signalStreamResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (m *signalStreamModel) toAPI(ctx context.Context) client.ReceiverStream {
	var ev []string
	m.EventsRequested.ElementsAs(ctx, &ev, false)
	return client.ReceiverStream{Name: m.Name.ValueString(), Description: m.Description.ValueString(), MetadataURL: m.MetadataURL.ValueString(),
		ClientID: m.ClientID.ValueString(), SecretGroup: m.SecretGroup.ValueString(), SecretName: m.SecretName.ValueString(),
		TokenDiscovery: m.TokenDiscovery.ValueString(), EventsRequested: ev}
}

func (m *signalStreamModel) fromAPI(s *client.ReceiverStream) {
	m.ID = types.StringValue(s.ID)
	m.Name = types.StringValue(s.Name)
	m.Description = types.StringValue(s.Description)
	m.MetadataURL = types.StringValue(s.MetadataURL)
	m.ClientID = types.StringValue(s.ClientID)
	m.SecretGroup = types.StringValue(s.SecretGroup)
	m.SecretName = types.StringValue(s.SecretName)
	m.TokenDiscovery = types.StringValue(s.TokenDiscovery)
	m.EventsRequested, _ = types.ListValueFrom(context.Background(), types.StringType, nonNil(s.EventsRequested))
	m.Status = types.StringValue(s.Status)
	m.PushEndpoint = types.StringValue(s.PushEndpoint)
}

func (r *signalStreamResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan signalStreamModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s, err := r.client.CreateReceiverStream(ctx, plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error creating signal stream", err.Error())
		return
	}
	plan.fromAPI(s)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *signalStreamResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state signalStreamModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s, err := r.client.GetReceiverStream(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading signal stream", err.Error())
		return
	}
	state.fromAPI(s)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *signalStreamResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state signalStreamModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s, err := r.client.UpdateReceiverStream(ctx, state.ID.ValueString(), plan.toAPI(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Error updating signal stream", err.Error())
		return
	}
	plan.fromAPI(s)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *signalStreamResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state signalStreamModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteReceiverStream(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting signal stream", err.Error())
	}
}

func (r *signalStreamResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// withoutKey returns a JSON object document without one top-level key (or the input if it isn't one).
func withoutKey(doc, key string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		return doc
	}
	delete(m, key)
	b, err := json.Marshal(m)
	if err != nil {
		return doc
	}
	return string(b)
}
