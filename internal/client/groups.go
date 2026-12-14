package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
)

const (
	groupsPath = "/v2.0/Groups"

	schemaGroup    = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaGroupExt = "urn:ietf:params:scim:schemas:extension:ibm:2.0:Group"

	// Verify allows at most 10,000 members on group creation; fetch them all.
	maxMembers = "10000"
)

// Group is the subset of a SCIM group managed by the provider. Members holds
// user IDs.
type Group struct {
	ID          string
	DisplayName string
	Description string
	Members     []string
}

type scimMember struct {
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
}

type scimGroupExt struct {
	Description string `json:"description,omitempty"`
}

type scimGroup struct {
	Schemas     []string      `json:"schemas,omitempty"`
	ID          string        `json:"id,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []scimMember  `json:"members,omitempty"`
	Ext         *scimGroupExt `json:"urn:ietf:params:scim:schemas:extension:ibm:2.0:Group,omitempty"`
}

func (s *scimGroup) toGroup() *Group {
	g := &Group{ID: s.ID, DisplayName: s.DisplayName, Members: []string{}}
	if s.Ext != nil {
		g.Description = s.Ext.Description
	}
	for _, m := range s.Members {
		if m.Type == "" || m.Type == "user" {
			g.Members = append(g.Members, m.Value)
		}
	}
	sort.Strings(g.Members)
	return g
}

func userMembers(ids []string) []scimMember {
	out := make([]scimMember, 0, len(ids))
	for _, id := range ids {
		out = append(out, scimMember{Type: "user", Value: id})
	}
	return out
}

// CreateGroup creates a group with the given user members.
func (c *Client) CreateGroup(ctx context.Context, g Group) (*Group, error) {
	body := scimGroup{
		Schemas:     []string{schemaGroup, schemaGroupExt},
		DisplayName: g.DisplayName,
		Members:     userMembers(g.Members),
	}
	if g.Description != "" {
		body.Ext = &scimGroupExt{Description: g.Description}
	}
	var out scimGroup
	if _, err := c.do(ctx, request{method: http.MethodPost, path: groupsPath, contentType: contentTypeSCIM, body: body}, &out); err != nil {
		return nil, err
	}
	// The create response does not reliably include members; read it back.
	return c.GetGroup(ctx, out.ID)
}

// GetGroup fetches a group and its direct members.
func (c *Client) GetGroup(ctx context.Context, id string) (*Group, error) {
	q := url.Values{"membershipType": {"firstLevelUsersAndGroups"}, "memberCount": {maxMembers}}
	var out scimGroup
	if _, err := c.do(ctx, request{method: http.MethodGet, path: groupsPath + "/" + url.PathEscape(id), query: q, contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	return out.toGroup(), nil
}

// FindGroupByName returns the group with the given display name, or a 404
// APIError if there is none.
func (c *Client) FindGroupByName(ctx context.Context, name string) (*Group, error) {
	var out struct {
		Resources []scimGroup `json:"Resources"`
	}
	q := url.Values{"filter": {fmt.Sprintf("displayName eq %q", name)}}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: groupsPath, query: q, contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	for _, r := range out.Resources {
		if r.DisplayName == name {
			return c.GetGroup(ctx, r.ID)
		}
	}
	return nil, &APIError{Method: http.MethodGet, Path: groupsPath, StatusCode: http.StatusNotFound, Body: "group " + name + " not found"}
}

// UpdateGroup brings a group's name, description and members in line with
// want, given the current state.
func (c *Client) UpdateGroup(ctx context.Context, current, want Group) (*Group, error) {
	var ops []patchOp
	if current.DisplayName != want.DisplayName {
		ops = append(ops, patchOp{Op: "replace", Path: "displayName", Value: want.DisplayName})
	}
	if current.Description != want.Description {
		ops = append(ops, patchOp{Op: "replace", Path: schemaGroupExt + ":description", Value: want.Description})
	}
	add, remove := diff(current.Members, want.Members)
	if len(add) > 0 {
		ops = append(ops, patchOp{Op: "add", Path: "members", Value: userMembers(add)})
	}
	for _, id := range remove {
		ops = append(ops, patchOp{Op: "remove", Path: fmt.Sprintf("members[value eq %q]", id)})
	}
	if len(ops) > 0 {
		if _, err := c.do(ctx, request{method: http.MethodPatch, path: groupsPath + "/" + url.PathEscape(current.ID), contentType: contentTypeSCIM, body: newPatch(ops)}, nil); err != nil {
			return nil, err
		}
	}
	return c.GetGroup(ctx, current.ID)
}

// DeleteGroup deletes a group. A missing group is not an error.
func (c *Client) DeleteGroup(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: groupsPath + "/" + url.PathEscape(id), contentType: contentTypeSCIM}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// diff returns the items to add to and remove from have to make it equal want.
func diff(have, want []string) (add, remove []string) {
	h := make(map[string]bool, len(have))
	for _, v := range have {
		h[v] = true
	}
	w := make(map[string]bool, len(want))
	for _, v := range want {
		w[v] = true
		if !h[v] {
			add = append(add, v)
		}
	}
	for _, v := range have {
		if !w[v] {
			remove = append(remove, v)
		}
	}
	return add, remove
}

// ListGroups returns groups matching a SCIM filter, without members.
func (c *Client) ListGroups(ctx context.Context, filter string) ([]*Group, error) {
	var out struct {
		Resources []scimGroup `json:"Resources"`
	}
	q := url.Values{"filter": {filter}, "attributes": {"id,displayName"}}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: groupsPath, query: q, contentType: contentTypeSCIM}, &out); err != nil {
		return nil, err
	}
	groups := make([]*Group, 0, len(out.Resources))
	for i := range out.Resources {
		groups = append(groups, &Group{ID: out.Resources[i].ID, DisplayName: out.Resources[i].DisplayName})
	}
	return groups, nil
}
