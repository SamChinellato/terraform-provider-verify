package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

func TestAgentLifecycle(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()

	a, err := c.CreateAgent(ctx, client.Agent{
		DisplayName: "tfacc-agent",
		Description: "first",
		Tags:        []string{"b", "a"},
		ExternalIDs: []string{"ext-1"},
		Owners:      []string{"user-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.Status != client.AgentStatusUnderReview || a.Description != "first" || a.CreatedBy == "" {
		t.Fatalf("created agent = %+v", a)
	}
	if fmt.Sprint(a.Tags) != "[a b]" || fmt.Sprint(a.Owners) != "[user-1]" {
		t.Fatalf("tags/owners = %v / %v", a.Tags, a.Owners)
	}

	post := requestsTo(mock, http.MethodPost, "/v1.0/Agents")[0]
	var body map[string]any
	_ = json.Unmarshal(post.Body, &body)
	if _, sent := body["status"]; sent {
		t.Error("status sent on create; Verify ignores it")
	}
	if post.ContentType != "application/scim+json" {
		t.Errorf("content type = %q", post.ContentType)
	}

	if found, err := c.FindAgentByName(ctx, "tfacc-agent"); err != nil || found.ID != a.ID {
		t.Fatalf("find = %+v, %v", found, err)
	}

	// Only changed fields are patched; emptied fields are removed.
	mock.ResetRequests()
	want := *a
	want.Description = ""
	want.Tags = nil
	want.Status = client.AgentStatusActive
	if a, err = c.UpdateAgent(ctx, *a, want); err != nil {
		t.Fatal(err)
	}
	if a.Status != client.AgentStatusActive || a.Description != "" || len(a.Tags) != 0 || fmt.Sprint(a.ExternalIDs) != "[ext-1]" {
		t.Fatalf("updated agent = %+v", a)
	}
	var patch struct{ Operations []struct{ Op, Path string } }
	_ = json.Unmarshal(requestsTo(mock, http.MethodPatch, "/v1.0/Agents")[0].Body, &patch)
	if fmt.Sprint(patch.Operations) != "[{remove description} {remove tags} {replace status}]" {
		t.Errorf("patch operations = %v", patch.Operations)
	}

	// An empty status means "don't touch it".
	mock.ResetRequests()
	same := *a
	same.Status = ""
	if _, err := c.UpdateAgent(ctx, *a, same); err != nil {
		t.Fatal(err)
	}
	if n := len(requestsTo(mock, http.MethodPatch, "/v1.0/Agents")); n != 0 {
		t.Errorf("no-op update sent %d PATCH requests", n)
	}

	if err := c.DeleteAgent(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetAgent(ctx, a.ID); !client.IsNotFound(err) {
		t.Fatalf("get after delete: %v", err)
	}
	if err := c.DeleteAgent(ctx, a.ID); err != nil {
		t.Fatalf("deleting a missing agent: %v", err)
	}
}

func TestCreateAgentWithStatus(t *testing.T) {
	c, _ := newClient(t)
	a, err := c.CreateAgent(context.Background(), client.Agent{DisplayName: "tfacc-active", Status: client.AgentStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != client.AgentStatusActive {
		t.Fatalf("status = %s, want ACTIVE", a.Status)
	}
}

func TestAgentConflictsAndPermissions(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	mock.SeedAgent("existing", client.AgentStatusActive)

	var apiErr *client.APIError
	if _, err := c.CreateAgent(ctx, client.Agent{DisplayName: "existing"}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate name: %v, want 409", err)
	}

	mock.DenyAgentStatusChanges = true
	if _, err := c.CreateAgent(ctx, client.Agent{DisplayName: "tfacc-x", Status: client.AgentStatusActive}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("status change without entitlement: %v, want 403", err)
	}
}

func TestLinkedAgentShowsClientsAndCannotBeDeleted(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	agentID := mock.SeedAgent("tfacc-linked", client.AgentStatusActive)
	appID, err := c.CreateApplication(ctx, client.Application{
		"name": "tfacc-runtime",
		"tags": []any{"purpose=agent_id", "other"},
		"providers": map[string]any{"oidc": map[string]any{"properties": map[string]any{
			"entityType": "agent", "entityId": agentID,
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	a, err := c.GetAgent(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.OAuthClients) != 1 || a.OAuthClients[0].ApplicationID != appID || fmt.Sprint(a.OAuthClients[0].Purposes) != "[agent_id]" || a.OAuthClients[0].ClientID == "" {
		t.Fatalf("oauth clients = %+v", a.OAuthClients)
	}

	var apiErr *client.APIError
	if err := c.DeleteAgent(ctx, agentID); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("delete linked agent: %v, want 409", err)
	}
	if err := c.DeleteApplication(ctx, appID); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteAgent(ctx, agentID); err != nil {
		t.Fatalf("delete after unlinking: %v", err)
	}
}

func TestListAgentsPaginates(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	for i := 0; i < 120; i++ {
		mock.SeedAgent(fmt.Sprintf("agent-%03d", i), client.AgentStatusActive)
	}
	mock.ResetRequests()
	agents, err := c.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range agents {
		seen[a.ID] = true
	}
	if len(seen) != 120 {
		t.Fatalf("listed %d unique agents, want 120", len(seen))
	}
	if n := len(requestsTo(mock, http.MethodGet, "/v1.0/Agents")); n != 3 {
		t.Errorf("pages fetched = %d, want 3", n)
	}
}
