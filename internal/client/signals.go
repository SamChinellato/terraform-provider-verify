package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
)

// --- Event types (shared signals) ------------------------------------------------------

const eventTypesPath = "/maestro/config/v1.0/event-types"

// EventType is a custom SSF event type and the playbooks Verify runs when one arrives.
type EventType struct {
	ID          string   `json:"-"`
	URI         string   `json:"eventTypeUri"`
	Name        string   `json:"eventName"`
	Description string   `json:"description"`
	Schema      string   `json:"validationJsonSchema"`
	Playbooks   []string `json:"-"`
}

type eventTypeWire struct {
	EventID     string `json:"eventId,omitempty"`
	URI         string `json:"eventTypeUri"`
	Name        string `json:"eventName"`
	Description string `json:"description"`
	Schema      string `json:"validationJsonSchema"`
	Actions     []struct {
		Action struct {
			WorkflowID string `json:"workflowId"`
		} `json:"action"`
	} `json:"receivedEventActions"`
}

func (e EventType) wire() eventTypeWire {
	w := eventTypeWire{URI: e.URI, Name: e.Name, Description: e.Description, Schema: e.Schema}
	for _, p := range e.Playbooks {
		var a struct {
			Action struct {
				WorkflowID string `json:"workflowId"`
			} `json:"action"`
		}
		a.Action.WorkflowID = p
		w.Actions = append(w.Actions, a)
	}
	if w.Actions == nil {
		w.Actions = []struct {
			Action struct {
				WorkflowID string `json:"workflowId"`
			} `json:"action"`
		}{}
	}
	return w
}

func (w eventTypeWire) eventType() *EventType {
	e := &EventType{ID: w.EventID, URI: w.URI, Name: w.Name, Description: w.Description, Schema: w.Schema, Playbooks: []string{}}
	for _, a := range w.Actions {
		e.Playbooks = append(e.Playbooks, a.Action.WorkflowID)
	}
	return e
}

// CreateEventType registers an event type and returns it as stored.
func (c *Client) CreateEventType(ctx context.Context, e EventType) (*EventType, error) {
	var out struct {
		EventID string `json:"eventId"`
	}
	if _, err := c.do(ctx, request{method: http.MethodPost, path: eventTypesPath, contentType: contentTypeJSON, body: e.wire()}, &out); err != nil {
		return nil, err
	}
	return c.GetEventType(ctx, out.EventID)
}

// GetEventType reads an event type by its eventId.
func (c *Client) GetEventType(ctx context.Context, id string) (*EventType, error) {
	var out eventTypeWire
	if _, err := c.do(ctx, request{method: http.MethodGet, path: eventTypesPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	if out.EventID == "" {
		out.EventID = id
	}
	return out.eventType(), nil
}

// FindEventTypeByURI returns the event type with the given URI, or a 404 APIError.
func (c *Client) FindEventTypeByURI(ctx context.Context, uri string) (*EventType, error) {
	q := url.Values{"pagination": {"limit=500&page=1"}, "sort": {"+name"}}
	var out struct {
		EventTypes []eventTypeWire `json:"eventTypes"`
	}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: eventTypesPath, query: q}, &out); err != nil {
		return nil, err
	}
	for _, w := range out.EventTypes {
		if w.URI == uri {
			return w.eventType(), nil
		}
	}
	return nil, &APIError{Method: http.MethodGet, Path: eventTypesPath, StatusCode: http.StatusNotFound, Body: "event type " + uri + " not found"}
}

// UpdateEventType replaces an event type.
func (c *Client) UpdateEventType(ctx context.Context, id string, e EventType) (*EventType, error) {
	if _, err := c.do(ctx, request{method: http.MethodPut, path: eventTypesPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: e.wire()}, nil); err != nil {
		return nil, err
	}
	return c.GetEventType(ctx, id)
}

// DeleteEventType removes an event type. A missing one is not an error.
func (c *Client) DeleteEventType(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: eventTypesPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// --- Playbooks (workflow models of type event) ---------------------------------------------

const modelsPath = "/v1.0/config/models"

// Playbook is an event-driven workflow model, addressed by its reference.
type Playbook struct {
	ID          string
	Reference   string
	Name        string
	Description string
	Model       string // the workflow model JSON
	Status      string
}

// CreatePlaybook uploads a playbook model and publishes it.
func (c *Client) CreatePlaybook(ctx context.Context, p Playbook) (*Playbook, error) {
	body, ct, err := playbookForm(p, true)
	if err != nil {
		return nil, err
	}
	if _, err := c.doRaw(ctx, http.MethodPost, modelsPath, ct, body); err != nil {
		return nil, err
	}
	if _, err := c.do(ctx, request{method: http.MethodPost, path: modelsPath + "/" + url.PathEscape(p.Reference) + "/publish"}, nil); err != nil {
		return nil, fmt.Errorf("playbook uploaded but not published: %w", err)
	}
	return c.GetPlaybook(ctx, p.Reference)
}

// UpdatePlaybook replaces a playbook's model, name and description and publishes it again.
func (c *Client) UpdatePlaybook(ctx context.Context, p Playbook) (*Playbook, error) {
	body, ct, err := playbookForm(p, false)
	if err != nil {
		return nil, err
	}
	if _, err := c.doRaw(ctx, http.MethodPut, modelsPath+"/"+url.PathEscape(p.Reference), ct, body); err != nil {
		return nil, err
	}
	// An update to a deployed playbook stays deployed; only a draft needs publishing
	// (publishing a deployed one is refused with CSIBZ0069E).
	got, err := c.GetPlaybook(ctx, p.Reference)
	if err != nil {
		return nil, err
	}
	if got.Status == "draft" {
		if _, err := c.do(ctx, request{method: http.MethodPost, path: modelsPath + "/" + url.PathEscape(p.Reference) + "/publish"}, nil); err != nil {
			return nil, fmt.Errorf("playbook updated but not published: %w", err)
		}
		return c.GetPlaybook(ctx, p.Reference)
	}
	return got, nil
}

// GetPlaybook reads a playbook by reference.
func (c *Client) GetPlaybook(ctx context.Context, ref string) (*Playbook, error) {
	var out struct {
		ID          string          `json:"id"`
		Reference   string          `json:"reference"`
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Status      string          `json:"status"`
		Model       json.RawMessage `json:"model"`
	}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: modelsPath + "/" + url.PathEscape(ref)}, &out); err != nil {
		return nil, err
	}
	model := string(out.Model)
	var s string
	if json.Unmarshal(out.Model, &s) == nil { // some tenants return the model as a JSON string
		model = s
	}
	return &Playbook{ID: out.ID, Reference: out.Reference, Name: out.Name, Description: out.Description, Model: model, Status: out.Status}, nil
}

// DeletePlaybook removes a playbook. A missing one is not an error.
func (c *Client) DeletePlaybook(ctx context.Context, ref string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: modelsPath + "/" + url.PathEscape(ref)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// playbookForm builds the multipart upload. On create Verify needs reference and type (form and
// model). On update it refuses both (CSIBZ0017E "reference/type input is not supported"), in the
// form and in the model, so they are left out; the reference stays the URL path.
func playbookForm(p Playbook, create bool) ([]byte, string, error) {
	var model map[string]any
	if err := json.Unmarshal([]byte(p.Model), &model); err != nil {
		return nil, "", fmt.Errorf("playbook model must be a JSON object: %w", err)
	}
	if create {
		model["reference"] = p.Reference
	} else {
		delete(model, "reference")
	}
	mj, _ := json.Marshal(model)
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, _ := w.CreateFormFile("model", "model.json")
	part.Write(mj)
	fields := map[string]string{"name": p.Name, "description": p.Description}
	if create {
		fields["reference"] = p.Reference
		fields["type"] = "event"
	}
	for _, k := range []string{"name", "reference", "description", "type"} {
		if v, ok := fields[k]; ok {
			w.WriteField(k, v)
		}
	}
	w.Close()
	return buf.Bytes(), w.FormDataContentType(), nil
}

// doRaw sends a non-JSON body (multipart) through the same auth and error handling as do().
func (c *Client) doRaw(ctx context.Context, method, path, contentType string, body []byte) (*http.Response, error) {
	return c.do(ctx, request{method: method, path: path, contentType: contentType, body: rawBody(body)}, nil)
}

// rawBody is sent as is instead of JSON-encoded (see client.do).
type rawBody []byte

// --- Key service secrets ------------------------------------------------------------------

const secretsPath = "/keyservice/v1.0/secrets"

// Secret is a named static secret in a key service group. Verify never returns the value.
type Secret struct {
	Group       string
	Name        string
	Description string
	Value       string
}

func (s Secret) body() map[string]any {
	return map[string]any{"name": s.Name, "value": s.Value, "type": "static", "description": s.Description, "groupName": s.Group}
}

// CreateSecret stores a secret.
func (c *Client) CreateSecret(ctx context.Context, s Secret) error {
	_, err := c.do(ctx, request{method: http.MethodPost, path: secretsPath + "/" + url.PathEscape(s.Group), contentType: contentTypeJSON, body: s.body()}, nil)
	return err
}

// GetSecret reads a secret's metadata (never its value).
func (c *Client) GetSecret(ctx context.Context, group, name string) (*Secret, error) {
	var out struct {
		Name        string `json:"name"`
		GroupName   string `json:"groupName"`
		Description string `json:"description"`
	}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: secretsPath + "/" + url.PathEscape(group) + "/" + url.PathEscape(name)}, &out); err != nil {
		return nil, err
	}
	return &Secret{Group: group, Name: out.Name, Description: out.Description}, nil
}

// UpdateSecret replaces a secret (value and description).
func (c *Client) UpdateSecret(ctx context.Context, s Secret) error {
	_, err := c.do(ctx, request{method: http.MethodPut, path: secretsPath + "/" + url.PathEscape(s.Group) + "/" + url.PathEscape(s.Name), contentType: contentTypeJSON, body: s.body()}, nil)
	return err
}

// DeleteSecret removes a secret. A missing one is not an error.
func (c *Client) DeleteSecret(ctx context.Context, group, name string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: secretsPath + "/" + url.PathEscape(group) + "/" + url.PathEscape(name)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// --- SSF receiver streams -------------------------------------------------------------------

const rxStreamsPath = "/antenna-rx/v1.0/rx-streams"

// ReceiverStream is an SSF receiver stream from a transmitter (push delivery).
type ReceiverStream struct {
	ID              string
	Name            string
	Description     string
	MetadataURL     string // transmitter's /.well-known/ssf-configuration
	ClientID        string // transmitter OAuth client
	SecretGroup     string // key service group holding the client secret
	SecretName      string
	TokenDiscovery  string // OIDC discovery of the issuer that mints the transmitter token
	EventsRequested []string
	Status          string
	PushEndpoint    string
}

func (s ReceiverStream) body() map[string]any {
	return map[string]any{
		"type": "ssf_receiver", "name": s.Name, "metadataUrl": s.MetadataURL, "pollInterval": 300, "maxEvents": 50,
		"authorizationScheme": map[string]any{"type": "urn:ietf:rfc:6749", "attributes": map[string]any{
			"grantType": "client_credentials", "clientId": s.ClientID, "clientAuthenticationMethod": "client_secret_post", "scope": "",
			"clientSecretRef": map[string]any{"group": s.SecretGroup, "name": s.SecretName}, "discoveryUrl": s.TokenDiscovery,
		}},
		"ssfStream": map[string]any{"description": s.Description, "delivery": map[string]any{"method": "urn:ietf:rfc:8935"}, "events_requested": s.EventsRequested},
	}
}

type rxWire struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	MetadataURL         string `json:"metadataUrl"`
	Status              string `json:"status"`
	AuthorizationScheme struct {
		Attributes struct {
			ClientID        string `json:"clientId"`
			DiscoveryURL    string `json:"discoveryUrl"`
			ClientSecretRef struct {
				Group string `json:"group"`
				Name  string `json:"name"`
			} `json:"clientSecretRef"`
		} `json:"attributes"`
	} `json:"authorizationScheme"`
	SSFStream struct {
		Description     string   `json:"description"`
		EventsRequested []string `json:"events_requested"`
		Delivery        struct {
			EndpointURL string `json:"endpoint_url"`
		} `json:"delivery"`
	} `json:"ssfStream"`
}

func (w rxWire) stream() *ReceiverStream {
	a := w.AuthorizationScheme.Attributes
	ev := w.SSFStream.EventsRequested
	if ev == nil {
		ev = []string{}
	}
	return &ReceiverStream{ID: w.ID, Name: w.Name, Description: w.SSFStream.Description, MetadataURL: w.MetadataURL, ClientID: a.ClientID,
		SecretGroup: a.ClientSecretRef.Group, SecretName: a.ClientSecretRef.Name, TokenDiscovery: a.DiscoveryURL,
		EventsRequested: ev, Status: w.Status, PushEndpoint: w.SSFStream.Delivery.EndpointURL}
}

// CreateReceiverStream asks Verify to create a stream with the transmitter and returns it.
func (c *Client) CreateReceiverStream(ctx context.Context, s ReceiverStream) (*ReceiverStream, error) {
	var out rxWire
	if _, err := c.do(ctx, request{method: http.MethodPost, path: rxStreamsPath, contentType: contentTypeJSON, body: s.body()}, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		return nil, fmt.Errorf("receiver stream created but its ID was not returned")
	}
	return c.GetReceiverStream(ctx, out.ID)
}

// GetReceiverStream reads a stream by ID.
func (c *Client) GetReceiverStream(ctx context.Context, id string) (*ReceiverStream, error) {
	var out rxWire
	if _, err := c.do(ctx, request{method: http.MethodGet, path: rxStreamsPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	return out.stream(), nil
}

// UpdateReceiverStream replaces a stream (whole-stream PUT, as the console does).
func (c *Client) UpdateReceiverStream(ctx context.Context, id string, s ReceiverStream) (*ReceiverStream, error) {
	if _, err := c.do(ctx, request{method: http.MethodPut, path: rxStreamsPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: s.body()}, nil); err != nil {
		return nil, err
	}
	return c.GetReceiverStream(ctx, id)
}

// DeleteReceiverStream removes a stream. A missing one is not an error.
func (c *Client) DeleteReceiverStream(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: rxStreamsPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}
