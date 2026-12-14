package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
	"github.com/SamChinellato/terraform-provider-verify/internal/verifytest"
)

func newClient(t *testing.T) (*client.Client, *verifytest.Server) {
	t.Helper()
	mock := verifytest.New(t)
	c, err := client.New(client.Config{
		Tenant:         mock.URL(),
		ClientID:       verifytest.ClientID,
		ClientSecret:   verifytest.ClientSecret,
		RetryBaseDelay: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, mock
}

func requestsTo(mock *verifytest.Server, method, pathPrefix string) []verifytest.Request {
	var out []verifytest.Request
	for _, r := range mock.Requests() {
		if r.Method == method && strings.HasPrefix(r.Path, pathPrefix) {
			out = append(out, r)
		}
	}
	return out
}

func TestNormalizeTenant(t *testing.T) {
	for in, want := range map[string]string{
		"t.verify.ibm.com":           "t.verify.ibm.com",
		"https://t.verify.ibm.com":   "t.verify.ibm.com",
		"https://t.verify.ibm.com/":  "t.verify.ibm.com",
		" t.verify.ibm.com/oauth2 ":  "t.verify.ibm.com",
		"http://127.0.0.1:8080/path": "127.0.0.1:8080",
		"":                           "",
	} {
		if got := client.NormalizeTenant(in); got != want {
			t.Errorf("NormalizeTenant(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewRequiresSettings(t *testing.T) {
	for name, cfg := range map[string]client.Config{
		"no tenant": {ClientID: "a", ClientSecret: "b"},
		"no id":     {Tenant: "t", ClientSecret: "b"},
		"no secret": {Tenant: "t", ClientID: "a"},
	} {
		if _, err := client.New(cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestTokenIsReusedAcrossRequests(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := c.ListUsers(ctx, `userName sw "x"`); err != nil {
			t.Fatal(err)
		}
	}
	if n := mock.TokenRequests(); n != 1 {
		t.Errorf("token requests = %d, want 1", n)
	}
}

func TestBadCredentialsFail(t *testing.T) {
	mock := verifytest.New(t)
	c, _ := client.New(client.Config{Tenant: mock.URL(), ClientID: verifytest.ClientID, ClientSecret: "wrong"})
	_, err := c.GetUser(context.Background(), "x")
	if err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("err = %v, want invalid_client", err)
	}
}

func TestRetriesTransientErrors(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		c, mock := newClient(t)
		mock.FailNext(http.MethodGet, "/v2.0/Users", status, 2, `{"detail":"slow down"}`)
		if _, err := c.ListUsers(context.Background(), `userName eq "x"`); err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		if n := len(requestsTo(mock, http.MethodGet, "/v2.0/Users")); n != 3 {
			t.Errorf("status %d: attempts = %d, want 3", status, n)
		}
	}
}

func TestRetryGivesUp(t *testing.T) {
	c, mock := newClient(t)
	mock.FailNext("", "/v2.0/Users", http.StatusServiceUnavailable, 100, "down")
	_, err := c.GetUser(context.Background(), "x")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("err = %v, want 503 APIError", err)
	}
	if n := len(mock.Requests()); n != 4 {
		t.Errorf("attempts = %d, want 4", n)
	}
}

func TestClientErrorsAreNotRetried(t *testing.T) {
	c, mock := newClient(t)
	mock.FailNext(http.MethodPost, "/v1.0/applications", http.StatusBadRequest, 1, `{"messageDescription":"bad"}`)
	_, err := c.CreateApplication(context.Background(), client.Application{"name": "x"})
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("err = %v, want 400 with body", err)
	}
	if n := len(mock.Requests()); n != 1 {
		t.Errorf("attempts = %d, want 1", n)
	}
}

func TestExpiredTokenIsAnError(t *testing.T) {
	// The oauth2 client only refreshes on expiry, not on 401, so a revoked
	// token surfaces as an error rather than a silent retry.
	c, mock := newClient(t)
	ctx := context.Background()
	if _, err := c.ListUsers(ctx, `userName eq "x"`); err != nil {
		t.Fatal(err)
	}
	mock.RevokeTokens()
	var apiErr *client.APIError
	if _, err := c.ListUsers(ctx, `userName eq "x"`); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("err = %v, want 401", err)
	}
}

func TestContextCancellationStopsRetries(t *testing.T) {
	mock := verifytest.New(t)
	c, _ := client.New(client.Config{Tenant: mock.URL(), ClientID: verifytest.ClientID, ClientSecret: verifytest.ClientSecret, RetryBaseDelay: time.Hour})
	mock.FailNext("", "/v2.0/Users", http.StatusTooManyRequests, 100, "")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.GetUser(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestUserLifecycle(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()

	u, err := c.CreateUser(ctx, client.User{UserName: "claire", GivenName: "Claire", FamilyName: "Analyst", Email: "c@example.com", Active: true},
		client.Notification{NotifyType: "EMAIL", NotifyPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == "" || u.GivenName != "Claire" || u.Email != "c@example.com" {
		t.Fatalf("created user = %+v", u)
	}

	post := requestsTo(mock, http.MethodPost, "/v2.0/Users")[0]
	if post.ContentType != "application/scim+json" {
		t.Errorf("content type = %q", post.ContentType)
	}
	var body map[string]any
	_ = json.Unmarshal(post.Body, &body)
	notify, _ := body["urn:ietf:params:scim:schemas:extension:ibm:2.0:Notification"].(map[string]any)
	if notify["notifyType"] != "EMAIL" || notify["notifyPassword"] != true {
		t.Errorf("notification = %v", notify)
	}
	if _, hasPassword := body["password"]; hasPassword {
		t.Error("a password was sent")
	}

	if got, err := c.FindUserByUserName(ctx, "claire"); err != nil || got.ID != u.ID {
		t.Fatalf("find = %+v, %v", got, err)
	}

	// Attributes the provider doesn't manage survive an update.
	mock.EditUser(u.ID, func(m map[string]any) { m["title"] = "Analyst" })
	u.GivenName, u.Email = "Clara", "clara@example.com"
	if u, err = c.UpdateUser(ctx, *u); err != nil {
		t.Fatal(err)
	}
	if u.GivenName != "Clara" || u.Email != "clara@example.com" || mock.User(u.ID)["title"] != "Analyst" {
		t.Fatalf("after update: %+v, stored %v", u, mock.User(u.ID))
	}

	if err := c.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetUser(ctx, u.ID); !client.IsNotFound(err) {
		t.Fatalf("get after delete: %v, want not found", err)
	}
	if err := c.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("deleting a missing user: %v", err)
	}
	if _, err := c.FindUserByUserName(ctx, "claire"); !client.IsNotFound(err) {
		t.Fatalf("find after delete: %v, want not found", err)
	}
}

func TestDuplicateUserNameIsReported(t *testing.T) {
	c, mock := newClient(t)
	mock.SeedUser("dave", "Dave", "Analyst", "d@example.com")
	_, err := c.CreateUser(context.Background(), client.User{UserName: "dave", GivenName: "D", FamilyName: "A", Active: true}, client.Notification{NotifyType: "NONE"})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("err = %v, want 409", err)
	}
}

func TestGroupMembershipChangesArePatched(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	a := mock.SeedUser("a", "A", "A", "a@example.com")
	b := mock.SeedUser("b", "B", "B", "b@example.com")
	d := mock.SeedUser("d", "D", "D", "d@example.com")

	g, err := c.CreateGroup(ctx, client.Group{DisplayName: "analysts", Description: "desc", Members: []string{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Members) != 2 || g.Description != "desc" {
		t.Fatalf("created group = %+v", g)
	}

	mock.ResetRequests()
	want := *g
	want.Members = []string{b, d}
	want.DisplayName = "analysts-2"
	if g, err = c.UpdateGroup(ctx, *g, want); err != nil {
		t.Fatal(err)
	}
	if strings.Join(g.Members, ",") != strings.Join([]string{b, d}, ",") || g.DisplayName != "analysts-2" {
		t.Fatalf("updated group = %+v", g)
	}

	patches := requestsTo(mock, http.MethodPatch, "/v2.0/Groups")
	if len(patches) != 1 {
		t.Fatalf("PATCH requests = %d, want 1", len(patches))
	}
	var body struct {
		Operations []struct {
			Op, Path string
			Value    any
		}
	}
	_ = json.Unmarshal(patches[0].Body, &body)
	ops := map[string]string{}
	for _, op := range body.Operations {
		ops[op.Op] += op.Path + ";"
	}
	if ops["add"] != "members;" || ops["remove"] != `members[value eq "`+a+`"];` || ops["replace"] != "displayName;" {
		t.Errorf("patch operations = %v", ops)
	}

	// No changes: no PATCH at all.
	mock.ResetRequests()
	if _, err := c.UpdateGroup(ctx, *g, *g); err != nil {
		t.Fatal(err)
	}
	if n := len(requestsTo(mock, http.MethodPatch, "/v2.0/Groups")); n != 0 {
		t.Errorf("no-op update sent %d PATCH requests", n)
	}

	if found, err := c.FindGroupByName(ctx, "analysts-2"); err != nil || found.ID != g.ID || len(found.Members) != 2 {
		t.Fatalf("find = %+v, %v", found, err)
	}
	if err := c.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatalf("deleting a missing group: %v", err)
	}
}

func TestApplicationLifecycle(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()

	id, err := c.CreateApplication(ctx, client.Application{
		"name": "app",
		"providers": map[string]any{"oidc": map[string]any{
			"properties": map[string]any{"grantTypes": map[string]any{"authorizationCode": true}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id == "" || mock.ApplicationID("app") != id {
		t.Fatalf("id = %q", id)
	}

	app, err := c.GetApplication(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	props := app["providers"].(map[string]any)["oidc"].(map[string]any)["properties"].(map[string]any)
	if props["clientId"] == "" || props["clientSecret"] == "" {
		t.Fatalf("generated credentials missing: %v", props)
	}

	app["description"] = "updated"
	if err := c.UpdateApplication(ctx, id, app); err != nil {
		t.Fatal(err)
	}
	put := requestsTo(mock, http.MethodPut, "/v1.0/applications")[0]
	if strings.Contains(string(put.Body), "_links") {
		t.Error("PUT body included read-only _links")
	}
	if mock.Application(id)["description"] != "updated" {
		t.Error("update not stored")
	}

	apps, err := c.ListApplications(ctx)
	if err != nil || len(apps) != 1 || apps[0].ID != id || apps[0].Name != "app" {
		t.Fatalf("list = %+v, %v", apps, err)
	}

	if err := c.DeleteApplication(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetApplication(ctx, id); !client.IsNotFound(err) {
		t.Fatalf("get after delete: %v", err)
	}
	if err := c.DeleteApplication(ctx, id); err != nil {
		t.Fatalf("deleting a missing application: %v", err)
	}
}

func TestListApplicationsPaginates(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	for i := 0; i < 250; i++ {
		if _, err := c.CreateApplication(ctx, client.Application{"name": fmt.Sprintf("app-%03d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	mock.ResetRequests()
	apps, err := c.ListApplications(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range apps {
		seen[a.ID] = true
	}
	if len(apps) != 250 || len(seen) != 250 {
		t.Fatalf("listed %d applications (%d unique), want 250", len(apps), len(seen))
	}
	if n := len(requestsTo(mock, http.MethodGet, "/v1.0/applications")); n != 3 {
		t.Errorf("pages fetched = %d, want 3", n)
	}
}

func TestApplicationAccess(t *testing.T) {
	c, _ := newClient(t)
	ctx := context.Background()
	id, err := c.CreateApplication(ctx, client.Application{"name": "app"})
	if err != nil {
		t.Fatal(err)
	}
	if a, err := c.GetApplicationAccess(ctx, id); err != nil || a.BirthRightAccess {
		t.Fatalf("initial access = %+v, %v", a, err)
	}
	if err := c.SetApplicationAccess(ctx, id, client.AccessChange{BirthRightAccess: true}); err != nil {
		t.Fatal(err)
	}
	if a, _ := c.GetApplicationAccess(ctx, id); !a.BirthRightAccess || a.RequestAccess {
		t.Fatalf("access = %+v", a)
	}
	if _, err := c.GetApplicationAccess(ctx, "missing"); !client.IsNotFound(err) {
		t.Fatalf("missing app: %v", err)
	}
}

func TestResolveAttributeID(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	for in, want := range map[string]string{"groupIds": "4", "4": "4", "email": "3"} {
		if got, err := c.ResolveAttributeID(ctx, in); err != nil || got != want {
			t.Errorf("ResolveAttributeID(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := c.ResolveAttributeID(ctx, "nope"); err == nil {
		t.Error("expected an error for an unknown attribute")
	}
	if got := c.AttributeName(ctx, "4", ""); got != "groupIds" {
		t.Errorf("AttributeName(4) = %q", got)
	}
	if got := c.AttributeName(ctx, "4", "4"); got != "4" {
		t.Errorf("AttributeName keeps a configured ID, got %q", got)
	}
	if n := len(requestsTo(mock, http.MethodGet, "/v1.0/attributes")); n != 1 {
		t.Errorf("attribute list fetched %d times, want 1", n)
	}
}

func TestListFilters(t *testing.T) {
	c, mock := newClient(t)
	ctx := context.Background()
	mock.SeedUser("tfacc-a", "A", "A", "a@example.com")
	mock.SeedUser("other", "O", "O", "o@example.com")
	mock.SeedGroup("tfacc-g")
	mock.SeedGroup("keep")

	users, err := c.ListUsers(ctx, `userName sw "tfacc-"`)
	if err != nil || len(users) != 1 || users[0].UserName != "tfacc-a" {
		t.Fatalf("users = %+v, %v", users, err)
	}
	groups, err := c.ListGroups(ctx, `displayName sw "tfacc-"`)
	if err != nil || len(groups) != 1 || groups[0].DisplayName != "tfacc-g" {
		t.Fatalf("groups = %+v, %v", groups, err)
	}
}
