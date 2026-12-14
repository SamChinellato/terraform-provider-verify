package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

const (
	usersPath = "/v2.0/Users"

	schemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaNotification = "urn:ietf:params:scim:schemas:extension:ibm:2.0:Notification"
	schemaPatchOp      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// User is the subset of a SCIM user managed by the provider.
type User struct {
	ID          string
	UserName    string
	GivenName   string
	FamilyName  string
	DisplayName string
	Email       string
	Active      bool
}

// Notification controls how Verify tells a new user about their account.
// NotifyType is "EMAIL" or "NONE". With EMAIL and no password, Verify emails
// the user a one-time password.
type Notification struct {
	NotifyType     string
	NotifyPassword bool
}

type scimName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type scimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type scimUser struct {
	Schemas     []string    `json:"schemas,omitempty"`
	ID          string      `json:"id,omitempty"`
	UserName    string      `json:"userName"`
	Name        *scimName   `json:"name,omitempty"`
	DisplayName string      `json:"displayName,omitempty"`
	Emails      []scimEmail `json:"emails,omitempty"`
	Active      *bool       `json:"active,omitempty"`
	Notify      *struct {
		NotifyType     string `json:"notifyType"`
		NotifyPassword bool   `json:"notifyPassword"`
	} `json:"urn:ietf:params:scim:schemas:extension:ibm:2.0:Notification,omitempty"`
}

func (s *scimUser) toUser() *User {
	u := &User{ID: s.ID, UserName: s.UserName, DisplayName: s.DisplayName, Active: s.Active == nil || *s.Active}
	if s.Name != nil {
		u.GivenName = s.Name.GivenName
		u.FamilyName = s.Name.FamilyName
	}
	for _, e := range s.Emails {
		if u.Email == "" || e.Primary {
			u.Email = e.Value
		}
	}
	return u
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

type patchBody struct {
	Schemas    []string  `json:"schemas"`
	Operations []patchOp `json:"Operations"`
}

func newPatch(ops []patchOp) patchBody {
	return patchBody{Schemas: []string{schemaPatchOp}, Operations: ops}
}

// CreateUser creates a Cloud Directory user without a password.
func (c *Client) CreateUser(ctx context.Context, u User, n Notification) (*User, error) {
	active := u.Active
	body := scimUser{
		Schemas:     []string{schemaUser, schemaNotification},
		UserName:    u.UserName,
		Name:        &scimName{GivenName: u.GivenName, FamilyName: u.FamilyName},
		DisplayName: u.DisplayName,
		Active:      &active,
	}
	if u.Email != "" {
		body.Emails = []scimEmail{{Value: u.Email, Type: "work", Primary: true}}
	}
	body.Notify = &struct {
		NotifyType     string `json:"notifyType"`
		NotifyPassword bool   `json:"notifyPassword"`
	}{NotifyType: n.NotifyType, NotifyPassword: n.NotifyPassword}

	var out scimUser
	if _, err := c.do(ctx, request{method: http.MethodPost, path: usersPath, contentType: contentTypeSCIM, body: body}, &out); err != nil {
		return nil, err
	}
	return out.toUser(), nil
}

// GetUser fetches a user by SCIM ID.
func (c *Client) GetUser(ctx context.Context, id string) (*User, error) {
	var out scimUser
	if _, err := c.do(ctx, request{method: http.MethodGet, path: usersPath + "/" + url.PathEscape(id), contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	return out.toUser(), nil
}

// FindUserByUserName returns the user with the given userName, or a 404
// APIError if there is none.
func (c *Client) FindUserByUserName(ctx context.Context, userName string) (*User, error) {
	var out struct {
		Resources []scimUser `json:"Resources"`
	}
	q := url.Values{"filter": {fmt.Sprintf("userName eq %q", userName)}}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: usersPath, query: q, contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	for _, r := range out.Resources {
		if r.UserName == userName {
			return r.toUser(), nil
		}
	}
	return nil, &APIError{Method: http.MethodGet, Path: usersPath, StatusCode: http.StatusNotFound, Body: "user " + userName + " not found"}
}

// UpdateUser patches only the fields managed by the provider, leaving every
// other attribute on the user untouched.
func (c *Client) UpdateUser(ctx context.Context, u User) (*User, error) {
	ops := []patchOp{
		{Op: "replace", Path: "name.givenName", Value: u.GivenName},
		{Op: "replace", Path: "name.familyName", Value: u.FamilyName},
		{Op: "replace", Path: "active", Value: u.Active},
	}
	if u.DisplayName != "" {
		ops = append(ops, patchOp{Op: "replace", Path: "displayName", Value: u.DisplayName})
	}
	if u.Email != "" {
		ops = append(ops, patchOp{Op: "replace", Path: "emails", Value: []scimEmail{{Value: u.Email, Type: "work", Primary: true}}})
	}
	if _, err := c.do(ctx, request{method: http.MethodPatch, path: usersPath + "/" + url.PathEscape(u.ID), contentType: contentTypeSCIM, body: newPatch(ops)}, nil); err != nil {
		return nil, err
	}
	return c.GetUser(ctx, u.ID)
}

// DeleteUser deletes a user. A missing user is not an error.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: usersPath + "/" + url.PathEscape(id), contentType: contentTypeSCIM}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListUsers returns users matching a SCIM filter, e.g. `userName sw "tfacc-"`.
func (c *Client) ListUsers(ctx context.Context, filter string) ([]*User, error) {
	var out struct {
		Resources []scimUser `json:"Resources"`
	}
	q := url.Values{"filter": {filter}}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: usersPath, query: q, contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	users := make([]*User, 0, len(out.Resources))
	for i := range out.Resources {
		users = append(users, out.Resources[i].toUser())
	}
	return users, nil
}
