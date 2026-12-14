package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Applications are handled as raw JSON maps rather than typed structs. The
// update API replaces the whole application, so the provider reads the
// current document, changes only the fields it manages and writes it back.
// Typed structs would drop or zero any field they do not model.

const (
	applicationsPath      = "/v1.0/applications"
	ownerApplicationsPath = "/v1.0/owner/applications"
	attributesPath        = "/v1.0/attributes"
)

// Application is a raw application document.
type Application = map[string]any

// CreateApplication creates an application and returns its ID.
func (c *Client) CreateApplication(ctx context.Context, app Application) (string, error) {
	var out Application
	resp, err := c.do(ctx, request{method: http.MethodPost, path: applicationsPath, contentType: contentTypeJSON, body: app}, &out)
	if err != nil {
		return "", err
	}
	if id := applicationIDFromLinks(out); id != "" {
		return id, nil
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		return lastSegment(loc), nil
	}
	return "", errors.New("create application response did not include an application ID")
}

// GetApplication fetches an application by ID.
func (c *Client) GetApplication(ctx context.Context, id string) (Application, error) {
	var out Application
	if _, err := c.do(ctx, request{method: http.MethodGet, path: applicationsPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateApplication replaces an application document.
func (c *Client) UpdateApplication(ctx context.Context, id string, app Application) error {
	body := make(Application, len(app))
	for k, v := range app {
		if k != "_links" {
			body[k] = v
		}
	}
	_, err := c.do(ctx, request{method: http.MethodPut, path: applicationsPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: body}, nil)
	return err
}

// DeleteApplication deletes an application. A missing application is not an
// error.
func (c *Client) DeleteApplication(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: applicationsPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// LockApplication serialises read-modify-write cycles on one application
// within this provider process. More than one resource can write the same
// application document (the application itself and its agent link), and the
// update API replaces the whole document, so unsynchronised writes in the
// same apply could drop each other's changes. Call the returned function to
// unlock.
func (c *Client) LockApplication(id string) func() {
	m, _ := c.appLocks.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// ApplicationAccess is who may use an application. BirthRightAccess is the
// console's "Automatic access for all users and groups".
type ApplicationAccess struct {
	BirthRightAccess bool
	RequestAccess    bool
	// Assignments are users and groups given access directly.
	Assignments []AccessAssignment
}

// Assignee subject types.
const (
	SubjectUser  = "user"
	SubjectGroup = "group"

	// grantDirect is an assignment that gives access directly, as opposed to
	// letting the user request it.
	grantDirect = "BRT"
)

// AccessAssignment is a user or group given access to an application.
type AccessAssignment struct {
	// ID identifies the assignment itself; it is needed to remove it.
	ID          string
	SubjectID   string
	SubjectType string // SubjectUser or SubjectGroup
	DisplayName string
}

type entitlementsResponse struct {
	BirthRightAccess bool `json:"birthRightAccess"`
	RequestAccess    bool `json:"requestAccess"`
	Entitlements     []struct {
		ID        string `json:"id"`
		GrantType string `json:"grantType"`
		Assignee  struct {
			SubjectID   string `json:"subjectId"`
			SubjectType string `json:"subjectType"`
			DisplayName string `json:"displayName"`
		} `json:"assignee"`
	} `json:"entitlements"`
}

// GetApplicationAccess reads an application's access settings, including
// users and groups given access directly.
func (c *Client) GetApplicationAccess(ctx context.Context, appID string) (*ApplicationAccess, error) {
	var out entitlementsResponse
	if _, err := c.do(ctx, request{method: http.MethodGet, path: ownerApplicationsPath + "/" + url.PathEscape(appID) + "/entitlements"}, &out); err != nil {
		return nil, err
	}
	a := &ApplicationAccess{BirthRightAccess: out.BirthRightAccess, RequestAccess: out.RequestAccess}
	for _, e := range out.Entitlements {
		if e.GrantType != grantDirect {
			continue
		}
		a.Assignments = append(a.Assignments, AccessAssignment{
			ID:          e.ID,
			SubjectID:   e.Assignee.SubjectID,
			SubjectType: e.Assignee.SubjectType,
			DisplayName: e.Assignee.DisplayName,
		})
	}
	return a, nil
}

// AccessChange describes a change to an application's access settings.
type AccessChange struct {
	BirthRightAccess bool
	RequestAccess    bool
	// Add are users and groups to give access directly.
	Add []AccessAssignment
	// Remove are assignment IDs (AccessAssignment.ID) to take away.
	Remove []string
}

// SetApplicationAccess changes an application's access settings.
// Assignments not mentioned in the change are left alone.
func (c *Client) SetApplicationAccess(ctx context.Context, appID string, ch AccessChange) error {
	additions := make([]any, 0, len(ch.Add))
	for _, a := range ch.Add {
		additions = append(additions, map[string]any{
			"assignee":  map[string]any{"subjectId": a.SubjectID, "subjectType": a.SubjectType},
			"grantType": grantDirect,
		})
	}
	deletions := ch.Remove
	if deletions == nil {
		deletions = []string{}
	}
	body := map[string]any{
		"birthRightAccess": ch.BirthRightAccess,
		"requestAccess":    ch.RequestAccess,
		"additions":        additions,
		"deletions":        deletions,
	}
	_, err := c.do(ctx, request{method: http.MethodPost, path: ownerApplicationsPath + "/" + url.PathEscape(appID) + "/entitlements", contentType: contentTypeJSON, body: body}, nil)
	return err
}

// ResolveAttributeID maps a Verify attribute name (e.g. "groupIds") to its
// ID. Values that already match an attribute ID are returned unchanged.
func (c *Client) ResolveAttributeID(ctx context.Context, nameOrID string) (string, error) {
	c.attrMu.Lock()
	defer c.attrMu.Unlock()

	if len(c.attrCache) == 0 {
		var raw json.RawMessage
		if _, err := c.do(ctx, request{method: http.MethodGet, path: attributesPath}, &raw); err != nil {
			return "", err
		}
		var attrs []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			CredName string `json:"credName"`
		}
		if err := json.Unmarshal(raw, &attrs); err != nil {
			return "", errors.New("unexpected format from " + attributesPath)
		}
		for _, a := range attrs {
			c.attrCache["id:"+a.ID] = a.ID
			if a.Name != "" {
				c.attrNames[a.ID] = a.Name
			}
			if a.Name != "" {
				c.attrCache["name:"+a.Name] = a.ID
			}
			if a.CredName != "" {
				c.attrCache["name:"+a.CredName] = a.ID
			}
		}
	}

	if id, ok := c.attrCache["id:"+nameOrID]; ok {
		return id, nil
	}
	if id, ok := c.attrCache["name:"+nameOrID]; ok {
		return id, nil
	}
	return "", errors.New("no Verify attribute named " + nameOrID)
}

// AttributeName maps an attribute ID back to a name. It returns want when
// that refers to the same attribute, so configuration round-trips, otherwise
// the attribute's name, or the ID if the attribute is unknown.
func (c *Client) AttributeName(ctx context.Context, id, want string) string {
	if want != "" {
		if got, err := c.ResolveAttributeID(ctx, want); err == nil && got == id {
			return want
		}
	}
	if _, err := c.ResolveAttributeID(ctx, id); err != nil {
		return id
	}
	c.attrMu.Lock()
	defer c.attrMu.Unlock()
	if name, ok := c.attrNames[id]; ok {
		return name
	}
	return id
}

func applicationIDFromLinks(app Application) string {
	links, _ := app["_links"].(map[string]any)
	self, _ := links["self"].(map[string]any)
	href, _ := self["href"].(string)
	if href == "" {
		return ""
	}
	return lastSegment(href)
}

func lastSegment(s string) string {
	s = strings.TrimRight(s, "/")
	return s[strings.LastIndex(s, "/")+1:]
}

// ApplicationSummary identifies an application.
type ApplicationSummary struct {
	ID   string
	Name string
}

// applicationsPageSize is the page size for listing applications. Verify
// rejects limits above 500 or so.
const applicationsPageSize = 100

// ListApplications returns the ID and name of every application.
func (c *Client) ListApplications(ctx context.Context) ([]ApplicationSummary, error) {
	var apps []ApplicationSummary
	for page := 1; ; page++ {
		var out struct {
			Embedded struct {
				Applications []Application `json:"applications"`
			} `json:"_embedded"`
			TotalCount int `json:"totalCount"`
		}
		q := url.Values{"limit": {strconv.Itoa(applicationsPageSize)}, "page": {strconv.Itoa(page)}}
		if _, err := c.do(ctx, request{method: http.MethodGet, path: applicationsPath, query: q}, &out); err != nil {
			return nil, err
		}
		for _, a := range out.Embedded.Applications {
			name, _ := a["name"].(string)
			apps = append(apps, ApplicationSummary{ID: applicationIDFromLinks(a), Name: name})
		}
		if len(out.Embedded.Applications) < applicationsPageSize || len(apps) >= out.TotalCount {
			return apps, nil
		}
	}
}
