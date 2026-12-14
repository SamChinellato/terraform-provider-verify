package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	agentsPath  = "/v1.0/Agents"
	schemaAgent = "urn:ietf:params:scim:schemas:core:ibm:2.0:Agent"

	// agentsPageSize is the page size for listing agents. Verify returns at
	// most 50 per page.
	agentsPageSize = 50
)

// Agent statuses.
const (
	AgentStatusActive      = "ACTIVE"
	AgentStatusSuspended   = "SUSPENDED"
	AgentStatusUnderReview = "UNDER_REVIEW"
)

// Agent is an AI agent identity in the agent registry.
type Agent struct {
	ID          string
	DisplayName string
	Description string
	Status      string
	Tags        []string
	ExternalIDs []string
	Owners      []string // Verify user IDs
	CreatedBy   string
	// OAuthClients are the applications linked to the agent. Read-only: links
	// are made on the application.
	OAuthClients []AgentOAuthClient
}

// AgentOAuthClient is an application linked to an agent.
type AgentOAuthClient struct {
	ClientID      string
	ApplicationID string
	Name          string
	Purposes      []string
}

type scimOwner struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Display string `json:"display,omitempty"`
}

type scimAgent struct {
	Schemas      []string    `json:"schemas,omitempty"`
	ID           string      `json:"id,omitempty"`
	DisplayName  string      `json:"displayName"`
	Description  string      `json:"description,omitempty"`
	Status       string      `json:"status,omitempty"`
	Tags         []string    `json:"tags,omitempty"`
	ExternalIDs  []string    `json:"externalIds,omitempty"`
	Owners       []scimOwner `json:"owners,omitempty"`
	CreatedBy    *scimOwner  `json:"createdBy,omitempty"`
	OAuthClients []struct {
		ClientID  string   `json:"clientId"`
		Display   string   `json:"display"`
		ClientURI string   `json:"clientUri"`
		Purposes  []string `json:"purposes"`
	} `json:"oauthClients,omitempty"`
}

func (s *scimAgent) toAgent() *Agent {
	a := &Agent{
		ID:          s.ID,
		DisplayName: s.DisplayName,
		Description: s.Description,
		Status:      s.Status,
		Tags:        sorted(s.Tags),
		ExternalIDs: sorted(s.ExternalIDs),
		Owners:      []string{},
	}
	for _, o := range s.Owners {
		a.Owners = append(a.Owners, o.Value)
	}
	sort.Strings(a.Owners)
	if s.CreatedBy != nil {
		a.CreatedBy = s.CreatedBy.Value
	}
	for _, c := range s.OAuthClients {
		a.OAuthClients = append(a.OAuthClients, AgentOAuthClient{
			ClientID:      c.ClientID,
			ApplicationID: lastSegment(c.ClientURI),
			Name:          c.Display,
			Purposes:      sorted(c.Purposes),
		})
	}
	sort.Slice(a.OAuthClients, func(i, j int) bool { return a.OAuthClients[i].ApplicationID < a.OAuthClients[j].ApplicationID })
	return a
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

func owners(ids []string) []scimOwner {
	out := make([]scimOwner, 0, len(ids))
	for _, id := range ids {
		out = append(out, scimOwner{Value: id, Type: "User"})
	}
	return out
}

// CreateAgent registers an agent. Verify always creates agents as
// UNDER_REVIEW, so a different status is applied with a follow-up update.
func (c *Client) CreateAgent(ctx context.Context, a Agent) (*Agent, error) {
	body := scimAgent{
		Schemas:     []string{schemaAgent},
		DisplayName: a.DisplayName,
		Description: a.Description,
		Tags:        a.Tags,
		ExternalIDs: a.ExternalIDs,
		Owners:      owners(a.Owners),
	}
	var out scimAgent
	if _, err := c.do(ctx, request{method: http.MethodPost, path: agentsPath, contentType: contentTypeSCIM, body: body}, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		return nil, fmt.Errorf("create agent response did not include an ID")
	}
	if a.Status != "" && a.Status != AgentStatusUnderReview {
		current := out.toAgent()
		want := *current
		want.Status = a.Status
		return c.UpdateAgent(ctx, *current, want)
	}
	return c.GetAgent(ctx, out.ID)
}

// GetAgent fetches an agent, including its linked OAuth clients.
func (c *Client) GetAgent(ctx context.Context, id string) (*Agent, error) {
	var out scimAgent
	if _, err := c.do(ctx, request{method: http.MethodGet, path: agentsPath + "/" + url.PathEscape(id), contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	return out.toAgent(), nil
}

// FindAgentByName returns the agent with the given display name, or a 404
// APIError if there is none.
func (c *Client) FindAgentByName(ctx context.Context, name string) (*Agent, error) {
	var out struct {
		Resources []scimAgent `json:"Resources"`
	}
	q := url.Values{"filter": {fmt.Sprintf("displayName eq %q", name)}, "attributes": {"displayName"}}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: agentsPath, query: q, contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	for _, r := range out.Resources {
		if r.DisplayName == name {
			return c.GetAgent(ctx, r.ID)
		}
	}
	return nil, &APIError{Method: http.MethodGet, Path: agentsPath, StatusCode: http.StatusNotFound, Body: "agent " + name + " not found"}
}

// ListAgents returns the ID, name and status of every agent.
func (c *Client) ListAgents(ctx context.Context) ([]*Agent, error) {
	var agents []*Agent
	// totalResults is unreliable, so page until a short page comes back.
	for start := 1; ; start += agentsPageSize {
		var out struct {
			Resources []scimAgent `json:"Resources"`
		}
		q := url.Values{
			"startIndex": {strconv.Itoa(start)},
			"count":      {strconv.Itoa(agentsPageSize)},
			"attributes": {"displayName,status"},
		}
		if _, err := c.do(ctx, request{method: http.MethodGet, path: agentsPath, query: q, contentType: contentTypeSCIM}, &out); err != nil {
			return nil, err
		}
		for i := range out.Resources {
			agents = append(agents, out.Resources[i].toAgent())
		}
		if len(out.Resources) < agentsPageSize {
			return agents, nil
		}
	}
}

// UpdateAgent patches the fields that differ between current and want. PATCH
// is used rather than PUT because PUT resets an omitted status to
// UNDER_REVIEW and replaces fields the provider may not manage.
func (c *Client) UpdateAgent(ctx context.Context, current, want Agent) (*Agent, error) {
	var ops []patchOp
	if want.DisplayName != current.DisplayName {
		ops = append(ops, patchOp{Op: "replace", Path: "displayName", Value: want.DisplayName})
	}
	if want.Description != current.Description {
		if want.Description == "" {
			ops = append(ops, patchOp{Op: "remove", Path: "description"})
		} else {
			ops = append(ops, patchOp{Op: "replace", Path: "description", Value: want.Description})
		}
	}
	ops = appendListOp(ops, "tags", current.Tags, want.Tags, toAnyList(want.Tags))
	ops = appendListOp(ops, "externalIds", current.ExternalIDs, want.ExternalIDs, toAnyList(want.ExternalIDs))
	ops = appendListOp(ops, "owners", current.Owners, want.Owners, owners(want.Owners))
	if want.Status != "" && want.Status != current.Status {
		ops = append(ops, patchOp{Op: "replace", Path: "status", Value: want.Status})
	}
	if len(ops) > 0 {
		if _, err := c.do(ctx, request{method: http.MethodPatch, path: agentsPath + "/" + url.PathEscape(current.ID), contentType: contentTypeSCIM, body: newPatch(ops)}, nil); err != nil {
			return nil, err
		}
	}
	return c.GetAgent(ctx, current.ID)
}

func appendListOp(ops []patchOp, path string, have, want []string, value any) []patchOp {
	if strings.Join(sorted(have), "\x00") == strings.Join(sorted(want), "\x00") {
		return ops
	}
	if len(want) == 0 {
		return append(ops, patchOp{Op: "remove", Path: path})
	}
	return append(ops, patchOp{Op: "replace", Path: path, Value: value})
}

func toAnyList(s []string) []any {
	out := make([]any, 0, len(s))
	for _, v := range s {
		out = append(out, v)
	}
	return out
}

// DeleteAgent deletes an agent. A missing agent is not an error. Verify
// refuses to delete an agent that still has linked applications.
func (c *Client) DeleteAgent(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: agentsPath + "/" + url.PathEscape(id), contentType: contentTypeSCIM}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}
