// Package verifytest is an in-memory mock of the IBM Verify APIs used by the
// provider, for tests at every layer.
//
// It models the behaviour the provider depends on and the rules observed on
// a real tenant:
//
//   - OAuth 2.0 client credentials, with tokens checked on every request
//   - SCIM users and groups, including PATCH, filters and unique names
//   - full-document application PUTs, with Verify's server-side defaults
//     (taken from a console-created application) filled in on create
//   - flags stored as "true"/"false" strings, as Verify returns them
//   - token exchange rejected without subject token types (CSIAQ0377)
//   - AI agents: created UNDER_REVIEW, eq-only filters, an unreliable
//     totalResults, links computed from applications' entityId, and no
//     deleting an agent that still has linked applications (CSINH2401E)
//
// Tests can inject failures, inspect requests, and change objects behind the
// provider's back to simulate edits made in the admin console.
package verifytest

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	// ClientID and ClientSecret are the API client credentials the mock accepts.
	ClientID     = "test-client"
	ClientSecret = "test-secret"
)

//go:embed testdata/application_defaults.json
var applicationDefaultsJSON []byte

// Attributes are the Verify attributes the mock knows. IDs match a real tenant.
var Attributes = []map[string]any{
	{"id": "1", "name": "username", "credName": "username"},
	{"id": "3", "name": "email", "credName": "email"},
	{"id": "4", "name": "groupIds", "credName": "groupIds"},
	{"id": "6", "name": "given_name", "credName": "given_name"},
	{"id": "7", "name": "family_name", "credName": "family_name"},
}

// Request is a request the mock received.
type Request struct {
	Method      string
	Path        string
	Query       url.Values
	ContentType string
	Body        []byte
}

type fault struct {
	method, pathPrefix string
	status             int
	body               string
	headers            map[string]string
	remaining          int
}

// Server is a running mock tenant.
type Server struct {
	srv *httptest.Server

	mu            sync.Mutex
	nextID        int
	tokens        map[string]bool
	tokenRequests int
	requests      []Request
	faults        []*fault

	users  map[string]map[string]any
	groups map[string]map[string]any
	apps   map[string]map[string]any
	access map[string]map[string]any
	agents map[string]map[string]any

	// policies maps access policy ID to name.
	policies map[string]string
	// policyDocs holds full v5 policies created through the API (ID -> document).
	policyDocs map[string]map[string]any
	// authDetailTypes holds RAR types (ID = base64url of the type URN -> document).
	authDetailTypes map[string]map[string]any
	// customAttrs holds CEL attributes created through the API (ID -> document).
	customAttrs map[string]map[string]any
	// playbooks (reference -> document), eventTypes (eventId -> document), secrets (group/name -> doc),
	// rxStreams (ID -> document): the shared signals APIs.
	playbooks  map[string]map[string]any
	eventTypes map[string]map[string]any
	// tokenTypes holds STS token types (ID -> document).
	tokenTypes map[string]map[string]any
	secrets    map[string]map[string]any
	rxStreams  map[string]map[string]any

	// DenyPolicyRead simulates an API client without readAccessPolicies.
	DenyPolicyRead bool

	// DenyAgentStatusChanges simulates an API client with writeAgents but
	// not manageAgentStatus: status changes are rejected with 403.
	DenyAgentStatusChanges bool
}

// New starts a mock tenant that is shut down when the test ends.
func New(t testing.TB) *Server {
	s := &Server{
		tokens: map[string]bool{},
		users:  map[string]map[string]any{},
		groups: map[string]map[string]any{},
		apps:   map[string]map[string]any{},
		access: map[string]map[string]any{},
		agents: map[string]map[string]any{},
		// Every tenant has this built-in policy.
		policies:        map[string]string{"1": "Allow access from all devices"},
		policyDocs:      map[string]map[string]any{},
		authDetailTypes: map[string]map[string]any{},
		customAttrs:     map[string]map[string]any{},
		playbooks:       map[string]map[string]any{},
		eventTypes:      map[string]map[string]any{},
		tokenTypes:      map[string]map[string]any{},
		secrets:         map[string]map[string]any{},
		rxStreams:       map[string]map[string]any{},
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.srv.Close)
	return s
}

// URL is the base URL, usable as the provider's tenant.
func (s *Server) URL() string { return s.srv.URL }

// Requests returns the API requests received so far, excluding token requests.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// ResetRequests clears the request log.
func (s *Server) ResetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

// TokenRequests is the number of successful token requests.
func (s *Server) TokenRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenRequests
}

// RevokeTokens invalidates every issued access token, as if they expired.
func (s *Server) RevokeTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]bool{}
}

// FailNext makes the next n requests whose method matches (empty matches
// any) and whose path starts with pathPrefix return status with body.
func (s *Server) FailNext(method, pathPrefix string, status, n int, body string) {
	s.FailNextWithHeaders(method, pathPrefix, status, n, body, nil)
}

// FailNextWithHeaders is FailNext with extra response headers, e.g. Retry-After.
func (s *Server) FailNextWithHeaders(method, pathPrefix string, status, n int, body string, headers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, &fault{method: method, pathPrefix: pathPrefix, status: status, body: body, headers: headers, remaining: n})
}

func (s *Server) id(prefix string) string {
	s.nextID++
	return fmt.Sprintf("%s%06d", prefix, s.nextID)
}

// --- out-of-band access, to simulate changes made in the console ---

// SeedUser creates a user directly and returns its ID.
func (s *Server) SeedUser(userName, givenName, familyName, email string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.id("u")
	s.users[id] = map[string]any{
		"id": id, "userName": userName, "active": true,
		"displayName": givenName + " " + familyName,
		"name":        map[string]any{"givenName": givenName, "familyName": familyName},
		"emails":      []any{map[string]any{"value": email, "type": "work", "primary": true}},
	}
	return id
}

// SeedGroup creates a group directly and returns its ID.
func (s *Server) SeedGroup(name string, memberIDs ...string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.id("g")
	members := []any{}
	for _, m := range memberIDs {
		members = append(members, map[string]any{"type": "user", "value": m})
	}
	s.groups[id] = map[string]any{"id": id, "displayName": name, "members": members}
	return id
}

// UserID returns the ID of the user with userName, or "".
func (s *Server) UserID(userName string) string { return s.findID(s.users, "userName", userName) }

// GroupID returns the ID of the group with display name, or "".
func (s *Server) GroupID(name string) string { return s.findID(s.groups, "displayName", name) }

// ApplicationID returns the ID of the application with name, or "".
func (s *Server) ApplicationID(name string) string { return s.findID(s.apps, "name", name) }

func (s *Server) findID(store map[string]map[string]any, key, value string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, v := range store {
		if v[key] == value {
			return id
		}
	}
	return ""
}

// User returns a copy of a stored user, or nil.
func (s *Server) User(id string) map[string]any { return s.get(s.users, id) }

// Group returns a copy of a stored group, or nil.
func (s *Server) Group(id string) map[string]any { return s.get(s.groups, id) }

// Application returns a copy of a stored application document, or nil.
func (s *Server) Application(id string) map[string]any { return s.get(s.apps, id) }

// Access returns an application's stored access settings, or nil.
func (s *Server) Access(appID string) map[string]any { return s.get(s.access, appID) }

func (s *Server) get(store map[string]map[string]any, id string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := store[id]; ok {
		return clone(v)
	}
	return nil
}

// EditUser changes a stored user in place.
func (s *Server) EditUser(id string, f func(map[string]any)) { s.edit(s.users, id, f) }

// EditGroup changes a stored group in place.
func (s *Server) EditGroup(id string, f func(map[string]any)) { s.edit(s.groups, id, f) }

// EditApplication changes a stored application document in place.
func (s *Server) EditApplication(id string, f func(map[string]any)) { s.edit(s.apps, id, f) }

func (s *Server) edit(store map[string]map[string]any, id string, f func(map[string]any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := store[id]; ok {
		f(v)
	}
}

// SetAccess sets an application's access flags directly, keeping its
// assignments.
func (s *Server) SetAccess(appID string, birthRight, request bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accessFor(appID)
	a["birthRightAccess"], a["requestAccess"] = birthRight, request
}

// Assign gives a user ("user") or group ("group") access to an application
// directly, as an administrator would in the console.
func (s *Server) Assign(appID, subjectType, subjectID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addAssignment(s.accessFor(appID), subjectType, subjectID)
}

// SeedPolicy creates an access policy and returns its ID.
func (s *Server) SeedPolicy(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	id := strconv.Itoa(2000000 + s.nextID)
	s.policies[id] = name
	return id
}

func (s *Server) accessFor(appID string) map[string]any {
	a, ok := s.access[appID]
	if !ok {
		a = map[string]any{"birthRightAccess": false, "requestAccess": false, "entitlements": []any{}}
		s.access[appID] = a
	}
	if _, ok := a["entitlements"]; !ok {
		a["entitlements"] = []any{}
	}
	return a
}

// addAssignment adds a direct assignment unless one exists. Like Verify, the
// assignment ID is the subject ID with a suffix.
func (s *Server) addAssignment(a map[string]any, subjectType, subjectID string) {
	list := a["entitlements"].([]any)
	for _, e := range list {
		if str(e.(map[string]any)["assignee"].(map[string]any)["subjectId"]) == subjectID {
			return
		}
	}
	display := ""
	if u, ok := s.users[subjectID]; ok {
		display = str(u["userName"])
	} else if g, ok := s.groups[subjectID]; ok {
		display = str(g["displayName"])
	}
	a["entitlements"] = append(list, map[string]any{
		"id":        subjectID + strings.ToUpper(subjectType[:1]),
		"grantType": "BRT",
		"created":   1,
		"assignee":  map[string]any{"subjectId": subjectID, "subjectType": subjectType, "displayName": display},
		"assigner":  map[string]any{"subjectId": ClientID},
	})
}

// DeleteUser removes a user directly.
func (s *Server) DeleteUser(id string) { s.del(s.users, id) }

// DeleteGroup removes a group directly.
func (s *Server) DeleteGroup(id string) { s.del(s.groups, id) }

// DeleteApplication removes an application directly.
func (s *Server) DeleteApplication(id string) {
	s.del(s.apps, id)
	s.del(s.access, id)
}

func (s *Server) del(store map[string]map[string]any, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(store, id)
}

// Names returns the names of every stored user, group and application.
func (s *Server) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, u := range s.users {
		out = append(out, str(u["userName"]))
	}
	for _, g := range s.groups {
		out = append(out, str(g["displayName"]))
	}
	for _, a := range s.apps {
		out = append(out, str(a["name"]))
	}
	for _, a := range s.agents {
		out = append(out, str(a["displayName"]))
	}
	for _, p := range s.policyDocs {
		out = append(out, str(p["name"]))
	}
	for _, t := range s.authDetailTypes {
		out = append(out, str(t["type"]))
	}
	for _, a := range s.customAttrs {
		out = append(out, str(a["name"]))
	}
	for ref := range s.playbooks {
		out = append(out, ref)
	}
	for _, e := range s.eventTypes {
		out = append(out, str(e["eventTypeUri"]))
	}
	for k := range s.secrets {
		out = append(out, strings.SplitN(k, "/", 2)[1])
	}
	for _, st := range s.rxStreams {
		out = append(out, str(st["name"]))
	}
	return out
}

// SeedAgent creates an agent directly and returns its ID.
func (s *Server) SeedAgent(displayName, status string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.uuid()
	s.agents[id] = map[string]any{"id": id, "schemas": []any{schemaAgent}, "displayName": displayName, "status": status}
	return id
}

// SeedApplication creates an OIDC application directly, linked to agentID
// when it is non-empty, and returns its ID.
func (s *Server) SeedApplication(name, agentID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.id("")
	props := map[string]any{"clientId": "client-" + id, "clientSecret": "secret-" + id}
	if agentID != "" {
		props["entityType"], props["entityId"] = "agent", agentID
	}
	s.apps[id] = map[string]any{"name": name, "providers": map[string]any{"oidc": map[string]any{"properties": props}}}
	return id
}

// AgentID returns the ID of the agent with displayName, or "".
func (s *Server) AgentID(displayName string) string {
	return s.findID(s.agents, "displayName", displayName)
}

// Agent returns a copy of a stored agent, or nil.
func (s *Server) Agent(id string) map[string]any { return s.get(s.agents, id) }

// EditAgent changes a stored agent in place.
func (s *Server) EditAgent(id string, f func(map[string]any)) { s.edit(s.agents, id, f) }

// DeleteAgent removes an agent directly, regardless of links.
func (s *Server) DeleteAgent(id string) { s.del(s.agents, id) }

// Counts returns the number of stored users, groups and applications.
func (s *Server) Counts() (users, groups, apps int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users), len(s.groups), len(s.apps)
}

// --- HTTP handling ---

var (
	reUser   = regexp.MustCompile(`^/v2\.0/Users/([^/]+)$`)
	reGroup  = regexp.MustCompile(`^/v2\.0/Groups/([^/]+)$`)
	reApp    = regexp.MustCompile(`^(?:/appaccess)?/v1\.0/applications/([^/]+)$`)
	reApps   = regexp.MustCompile(`^(?:/appaccess)?/v1\.0/applications$`)
	reAccess = regexp.MustCompile(`^/v1\.0/owner/applications/([^/]+)/entitlements$`)
	reAgent  = regexp.MustCompile(`^/v1\.0/Agents/([^/]+)$`)

	rePolicy         = regexp.MustCompile(`^/v5\.0/policyvault/accesspolicy/([^/]+)$`)
	reAuthDetailType = regexp.MustCompile(`^/oidc-mgmt/v1\.0/auth-detail-types/([^/]+)$`)
	reAttribute      = regexp.MustCompile(`^/v1\.0/attributes/([^/]+)$`)

	rePlaybook        = regexp.MustCompile(`^/v1\.0/config/models/([^/]+)$`)
	rePlaybookPublish = regexp.MustCompile(`^/v1\.0/config/models/([^/]+)/publish$`)
	reEventType       = regexp.MustCompile(`^/maestro/config/v1\.0/event-types/([^/]+)$`)
	reTokenType       = regexp.MustCompile(`^/v1\.0/sts/tokentypes/([^/]+)$`)
	reSecretGroup     = regexp.MustCompile(`^/keyservice/v1\.0/secrets/([^/]+)$`)
	reSecret          = regexp.MustCompile(`^/keyservice/v1\.0/secrets/([^/]+)/([^/]+)$`)
	reStream          = regexp.MustCompile(`^/antenna-rx/v1\.0/rx-streams/([^/]+)$`)
)

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	s.mu.Lock()
	defer s.mu.Unlock()

	if r.URL.Path == "/oauth2/token" {
		s.token(w, r, body)
		return
	}

	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), ContentType: r.Header.Get("Content-Type"), Body: body})

	if f := s.matchFault(r); f != nil {
		for k, v := range f.headers {
			w.Header().Set(k, v)
		}
		writeRaw(w, f.status, f.body)
		return
	}

	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || !s.tokens[strings.TrimPrefix(auth, "Bearer ")] {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"messageId": "CSIAH0619E", "messageDescription": "Unauthorized"})
		return
	}

	p := r.URL.Path
	switch {
	case p == "/v1.0/attributes" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, Attributes)

	case p == "/v2.0/Users":
		s.collection(w, r, body, s.users, "u", "userName")
	case reUser.MatchString(p):
		s.scimItem(w, r, body, s.users, reUser.FindStringSubmatch(p)[1])

	case p == "/v2.0/Groups":
		s.collection(w, r, body, s.groups, "g", "displayName")
	case reGroup.MatchString(p):
		s.scimItem(w, r, body, s.groups, reGroup.FindStringSubmatch(p)[1])

	case reApps.MatchString(p):
		s.applications(w, r, body)
	case reApp.MatchString(p):
		s.application(w, r, body, reApp.FindStringSubmatch(p)[1])
	case reAccess.MatchString(p):
		s.applicationAccess(w, r, body, reAccess.FindStringSubmatch(p)[1])

	case p == "/v1.0/Agents":
		s.agentCollection(w, r, body)
	case reAgent.MatchString(p):
		s.agent(w, r, body, reAgent.FindStringSubmatch(p)[1])

	case p == "/v5.0/policyvault/accesspolicy" && r.Method == http.MethodPost:
		s.createPolicy(w, body)
	case p == "/v5.0/policyvault/accesspolicy" && r.Method == http.MethodGet:
		s.accessPolicies(w, r)
	case rePolicy.MatchString(p):
		s.policyDoc(w, r, body, rePolicy.FindStringSubmatch(p)[1])

	case p == "/oidc-mgmt/v1.0/auth-detail-types" && r.Method == http.MethodPost:
		s.createAuthDetailType(w, body)
	case reAuthDetailType.MatchString(p):
		s.authDetailType(w, r, body, reAuthDetailType.FindStringSubmatch(p)[1])

	case p == "/v1.0/config/models" && r.Method == http.MethodPost:
		s.createPlaybook(w, r, body)
	case rePlaybookPublish.MatchString(p):
		s.publishPlaybook(w, rePlaybookPublish.FindStringSubmatch(p)[1])
	case rePlaybook.MatchString(p):
		s.playbook(w, r, body, rePlaybook.FindStringSubmatch(p)[1])

	case p == "/maestro/config/v1.0/event-types" && r.Method == http.MethodPost:
		s.createEventType(w, body)
	case p == "/maestro/config/v1.0/event-types" && r.Method == http.MethodGet:
		list := []any{}
		for _, id := range sortedKeys(s.eventTypes) {
			list = append(list, s.eventTypes[id])
		}
		writeJSON(w, http.StatusOK, map[string]any{"eventTypes": list})
	case reEventType.MatchString(p):
		s.item(w, r, body, s.eventTypes, reEventType.FindStringSubmatch(p)[1], "eventId")

	case p == "/v1.0/sts/tokentypes" && r.Method == http.MethodPost:
		s.createTokenType(w, body)
	case p == "/v1.0/sts/tokentypes" && r.Method == http.MethodGet:
		list := []any{}
		for _, id := range sortedKeys(s.tokenTypes) {
			list = append(list, s.tokenTypes[id])
		}
		writeJSON(w, http.StatusOK, map[string]any{"ststokenTypes": list, "count": len(list)})
	case reTokenType.MatchString(p) && r.Method == http.MethodPatch:
		writeJSON(w, http.StatusMethodNotAllowed, nil) // like the tenant
	case reTokenType.MatchString(p):
		s.item(w, r, body, s.tokenTypes, reTokenType.FindStringSubmatch(p)[1], "id")

	case reSecretGroup.MatchString(p) && r.Method == http.MethodPost:
		s.createSecret(w, body, reSecretGroup.FindStringSubmatch(p)[1])
	case reSecret.MatchString(p):
		m := reSecret.FindStringSubmatch(p)
		s.secret(w, r, body, m[1]+"/"+m[2])

	case p == "/antenna-rx/v1.0/rx-streams" && r.Method == http.MethodPost:
		s.createStream(w, body)
	case reStream.MatchString(p):
		s.item(w, r, body, s.rxStreams, reStream.FindStringSubmatch(p)[1], "id")

	case p == "/v1.0/attributes" && r.Method == http.MethodPost:
		s.createCustomAttr(w, body)
	case reAttribute.MatchString(p):
		s.customAttr(w, r, body, reAttribute.FindStringSubmatch(p)[1])

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "mock: no route for " + r.Method + " " + p})
	}
}

func (s *Server) matchFault(r *http.Request) *fault {
	for i, f := range s.faults {
		if (f.method == "" || f.method == r.Method) && strings.HasPrefix(r.URL.Path, f.pathPrefix) {
			f.remaining--
			if f.remaining <= 0 {
				s.faults = append(s.faults[:i], s.faults[i+1:]...)
			}
			return f
		}
	}
	return nil
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, body []byte) {
	form, _ := url.ParseQuery(string(body))
	id, secret := form.Get("client_id"), form.Get("client_secret")
	if u, p, ok := r.BasicAuth(); ok {
		id, secret = u, p
	}
	if r.Method != http.MethodPost || form.Get("grant_type") != "client_credentials" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
		return
	}
	if id != ClientID || secret != ClientSecret {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
		return
	}
	s.tokenRequests++
	tok := s.id("tok")
	s.tokens[tok] = true
	writeJSON(w, http.StatusOK, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 7200})
}

// --- SCIM ---

var reFilter = regexp.MustCompile(`^(\w+) (eq|sw|co) "(.*)"$`)

func (s *Server) collection(w http.ResponseWriter, r *http.Request, body []byte, store map[string]map[string]any, prefix, nameKey string) {
	switch r.Method {
	case http.MethodGet:
		out := []any{}
		var m []string
		if f := r.URL.Query().Get("filter"); f != "" {
			if m = reFilter.FindStringSubmatch(f); m == nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid filter"})
				return
			}
		}
		for _, v := range store {
			if m == nil || matches(fmt.Sprint(v[m[1]]), m[2], m[3]) {
				out = append(out, clone(v))
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"totalResults": len(out), "Resources": out})

	case http.MethodPost:
		if !isSCIM(r) {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"detail": "expected application/scim+json"})
			return
		}
		var v map[string]any
		if err := json.Unmarshal(body, &v); err != nil || v[nameKey] == nil || v[nameKey] == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": nameKey + " is required"})
			return
		}
		for _, e := range store {
			if strings.EqualFold(fmt.Sprint(e[nameKey]), fmt.Sprint(v[nameKey])) {
				writeJSON(w, http.StatusConflict, map[string]any{"detail": nameKey + " already exists", "status": "409"})
				return
			}
		}
		delete(v, "urn:ietf:params:scim:schemas:extension:ibm:2.0:Notification")
		delete(v, "schemas")
		v["id"] = s.id(prefix)
		if prefix == "u" {
			if _, ok := v["active"]; !ok {
				v["active"] = true
			}
		}
		store[v["id"].(string)] = v
		writeJSON(w, http.StatusCreated, v)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func matches(v, op, want string) bool {
	switch op {
	case "eq":
		return strings.EqualFold(v, want)
	case "sw":
		return strings.HasPrefix(v, want)
	default:
		return strings.Contains(v, want)
	}
}

func isSCIM(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/scim+json")
}

var reMemberFilter = regexp.MustCompile(`^members\[value eq "(.*)"\]$`)

func (s *Server) scimItem(w http.ResponseWriter, r *http.Request, body []byte, store map[string]map[string]any, id string) {
	res, ok := store[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": "resource " + id + " not found", "status": "404"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, clone(res))
	case http.MethodDelete:
		delete(store, id)
		writeRaw(w, http.StatusNoContent, "")
	case http.MethodPatch:
		if !isSCIM(r) {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"detail": "expected application/scim+json"})
			return
		}
		var patch struct {
			Schemas    []string `json:"schemas"`
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value any    `json:"value"`
			} `json:"Operations"`
		}
		if err := json.Unmarshal(body, &patch); err != nil || len(patch.Schemas) == 0 || len(patch.Operations) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid patch body"})
			return
		}
		updated := clone(res)
		for _, op := range patch.Operations {
			if err := applyPatch(updated, op.Op, op.Path, op.Value); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
				return
			}
		}
		store[id] = updated
		writeRaw(w, http.StatusNoContent, "")
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func applyPatch(res map[string]any, op, path string, value any) error {
	switch {
	case op == "add" && path == "members":
		add, ok := value.([]any)
		if !ok {
			return fmt.Errorf("members value must be an array")
		}
		existing, _ := res["members"].([]any)
		have := map[any]bool{}
		for _, m := range existing {
			have[m.(map[string]any)["value"]] = true
		}
		for _, m := range add {
			if !have[m.(map[string]any)["value"]] {
				existing = append(existing, m)
			}
		}
		res["members"] = existing
	case op == "remove" && reMemberFilter.MatchString(path):
		id := reMemberFilter.FindStringSubmatch(path)[1]
		existing, _ := res["members"].([]any)
		kept := []any{}
		for _, m := range existing {
			if m.(map[string]any)["value"] != id {
				kept = append(kept, m)
			}
		}
		res["members"] = kept
	case op == "replace":
		if i := strings.LastIndex(path, ":"); i > 0 {
			obj(res, path[:i])[path[i+1:]] = value
			return nil
		}
		parts := strings.Split(path, ".")
		m := res
		for _, part := range parts[:len(parts)-1] {
			m = obj(m, part)
		}
		m[parts[len(parts)-1]] = value
	default:
		return fmt.Errorf("unsupported patch operation %s %s", op, path)
	}
	return nil
}

// --- applications ---

// stringFlags are stored as "true"/"false" strings, as Verify returns them.
var stringFlags = []string{"doNotGenerateClientSecret", "generateRefreshToken", "renewRefreshToken", "signIdToken", "sendAllKnownUserAttributes"}

func (s *Server) applications(w http.ResponseWriter, r *http.Request, body []byte) {
	switch r.Method {
	case http.MethodGet:
		// Pages are 1-based; limits above 500 are rejected, as on a real tenant.
		limit, page := 20, 1
		q := r.URL.Query()
		if v := q.Get("limit"); v != "" {
			limit, _ = strconv.Atoi(v)
		}
		if v := q.Get("page"); v != "" {
			page, _ = strconv.Atoi(v)
		}
		if limit > 500 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIAD0126", "messageDescription": "specified limit parameter value exceeded allowed limit."})
			return
		}
		if limit < 1 || page < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIAD0018", "messageDescription": "The pagination parameter is invalid."})
			return
		}
		ids := make([]string, 0, len(s.apps))
		for id := range s.apps {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		list := []any{}
		for i := (page - 1) * limit; i < len(ids) && i < page*limit; i++ {
			c := clone(s.apps[ids[i]])
			c["_links"] = selfLink(ids[i])
			list = append(list, c)
		}
		writeJSON(w, http.StatusOK, map[string]any{"_embedded": map[string]any{"applications": list}, "totalCount": len(ids)})
	case http.MethodPost:
		app, ok := s.validApplication(w, body)
		if !ok {
			return
		}
		var defaults map[string]any
		_ = json.Unmarshal(applicationDefaultsJSON, &defaults)
		app = merge(defaults, app)
		id := s.id("")
		props := obj(obj(obj(app, "providers"), "oidc"), "properties")
		if !flag(props["doNotGenerateClientSecret"]) {
			props["clientSecret"] = "secret-" + id
		}
		props["clientId"] = "client-" + id
		normalize(app)
		s.apps[id] = app
		writeJSON(w, http.StatusCreated, map[string]any{"_links": selfLink(id)})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func (s *Server) application(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	app, ok := s.apps[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageId": "CSIAQ0156", "messageDescription": "Application not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		c := clone(app)
		c["_links"] = selfLink(id)
		writeJSON(w, http.StatusOK, c)
	case http.MethodPut:
		next, ok := s.validApplication(w, body)
		if !ok {
			return
		}
		// Generated credentials can't be changed through PUT.
		oldProps := obj(obj(obj(app, "providers"), "oidc"), "properties")
		props := obj(obj(obj(next, "providers"), "oidc"), "properties")
		props["clientId"] = oldProps["clientId"]
		if _, set := props["clientSecret"]; !set {
			props["clientSecret"] = oldProps["clientSecret"]
		}
		delete(next, "_links")
		normalize(next)
		s.apps[id] = next
		writeRaw(w, http.StatusNoContent, "")
	case http.MethodDelete:
		delete(s.apps, id)
		delete(s.access, id)
		writeRaw(w, http.StatusNoContent, "")
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func (s *Server) validApplication(w http.ResponseWriter, body []byte) (map[string]any, bool) {
	var app map[string]any
	if err := json.Unmarshal(body, &app); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "malformed JSON"})
		return nil, false
	}
	if strings.TrimSpace(str(app["name"])) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIAQ0001", "messageDescription": "Application name is required."})
		return nil, false
	}
	oidc := obj(obj(app, "providers"), "oidc")
	props := obj(oidc, "properties")
	extra := obj(props, "additionalConfig")
	if flag(obj(props, "grantTypes")["tokenExchange"]) {
		if types, _ := extra["subjectTokenTypes"].([]any); len(types) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIAQ0377", "messageDescription": "At least one subject token type is required."})
			return nil, false
		}
	}
	if pol, ok := app["authPolicy"].(map[string]any); ok {
		name, known := s.policies[str(pol["id"])]
		if !known {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "unknown access policy " + str(pol["id"])})
			return nil, false
		}
		pol["name"] = name // returned on reads only, as Verify does
	}
	switch t := str(obj(oidc, "token")["accessTokenType"]); t {
	case "", "default", "jwt":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "invalid accessTokenType " + t})
		return nil, false
	}
	return app, true
}

func (s *Server) applicationAccess(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	if _, ok := s.apps[id]; !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageId": "CSIAQ0156", "messageDescription": "Application not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.accessFor(id))
	case http.MethodPost:
		var b struct {
			BirthRightAccess bool     `json:"birthRightAccess"`
			RequestAccess    bool     `json:"requestAccess"`
			Deletions        []string `json:"deletions"`
			Additions        []struct {
				GrantType string `json:"grantType"`
				Assignee  struct {
					SubjectID   string `json:"subjectId"`
					SubjectType string `json:"subjectType"`
				} `json:"assignee"`
			} `json:"additions"`
		}
		if err := json.Unmarshal(body, &b); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "malformed JSON"})
			return
		}
		// Validate everything before changing anything.
		for _, add := range b.Additions {
			_, isUser := s.users[add.Assignee.SubjectID]
			_, isGroup := s.groups[add.Assignee.SubjectID]
			if (add.Assignee.SubjectType == "user" && !isUser) || (add.Assignee.SubjectType == "group" && !isGroup) ||
				(add.Assignee.SubjectType != "user" && add.Assignee.SubjectType != "group") {
				writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "unknown " + add.Assignee.SubjectType + " " + add.Assignee.SubjectID})
				return
			}
		}
		a := s.accessFor(id)
		a["birthRightAccess"], a["requestAccess"] = b.BirthRightAccess, b.RequestAccess
		del := map[string]bool{}
		for _, d := range b.Deletions {
			del[d] = true
		}
		kept := []any{}
		for _, e := range a["entitlements"].([]any) {
			if !del[str(e.(map[string]any)["id"])] {
				kept = append(kept, e)
			}
		}
		a["entitlements"] = kept
		for _, add := range b.Additions {
			s.addAssignment(a, add.Assignee.SubjectType, add.Assignee.SubjectID)
		}
		writeRaw(w, http.StatusOK, "")
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func (s *Server) accessPolicies(w http.ResponseWriter, r *http.Request) {
	if s.DenyPolicyRead {
		writeJSON(w, http.StatusForbidden, map[string]any{"messageId": "CSIAK4300E", "messageDescription": "You are not authorized to access this resource."})
		return
	}
	limit, page := 50, 1
	for _, kv := range strings.Split(r.URL.Query().Get("pagination"), "&") {
		k, v, _ := strings.Cut(kv, "=")
		n, _ := strconv.Atoi(v)
		if k == "limit" && n > 0 {
			limit = n
		}
		if k == "page" && n > 0 {
			page = n
		}
	}
	ids := make([]string, 0, len(s.policies))
	for id := range s.policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := []any{}
	for i := (page - 1) * limit; i < len(ids) && i < page*limit; i++ {
		n, _ := strconv.Atoi(ids[i])
		out = append(out, map[string]any{"id": n, "name": s.policies[ids[i]], "description": ""})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": len(ids), "count": len(out), "limit": limit, "page": page, "policies": out})
}

// normalize converts flags to the string form Verify stores.
func normalize(app map[string]any) {
	oidc := obj(obj(app, "providers"), "oidc")
	props := obj(oidc, "properties")
	grants := obj(props, "grantTypes")
	for k, v := range grants {
		grants[k] = strconv.FormatBool(flag(v))
	}
	for _, k := range stringFlags {
		if v, ok := props[k]; ok {
			props[k] = strconv.FormatBool(flag(v))
		}
	}
	if v, ok := oidc["requirePkceVerification"]; ok {
		oidc["requirePkceVerification"] = strconv.FormatBool(flag(v))
	}
	// The tenant returns redirect URIs sorted, not in the order they were sent (seen 2026-12-18).
	if uris, ok := props["redirectUris"].([]any); ok {
		sorted := append([]any(nil), uris...)
		sort.Slice(sorted, func(i, j int) bool { return fmt.Sprint(sorted[i]) < fmt.Sprint(sorted[j]) })
		props["redirectUris"] = sorted
	}
}

// merge returns base overlaid with over, recursing into nested objects.
func merge(base, over map[string]any) map[string]any {
	out := clone(base)
	for k, v := range over {
		if vm, ok := v.(map[string]any); ok {
			if bm, ok := out[k].(map[string]any); ok {
				out[k] = merge(bm, vm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// --- helpers ---

func selfLink(id string) map[string]any {
	return map[string]any{"self": map[string]any{"href": "/appaccess/v1.0/applications/" + id}}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeRaw(w http.ResponseWriter, status int, body string) {
	if body != "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func obj(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	v := map[string]any{}
	m[key] = v
	return v
}

func flag(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		b, _ := strconv.ParseBool(t)
		return b
	}
	return false
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// --- agents ---

const schemaAgent = "urn:ietf:params:scim:schemas:core:ibm:2.0:Agent"

var (
	agentStatuses   = map[string]bool{"ACTIVE": true, "SUSPENDED": true, "UNDER_REVIEW": true}
	agentPatchPaths = map[string]bool{"displayName": true, "description": true, "status": true, "tags": true, "externalIds": true, "owners": true}
	reAgentFilter   = regexp.MustCompile(`^(displayName|id|externalId|status) (\w+) "(.*)"$`)
)

func (s *Server) uuid() string {
	s.nextID++
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", s.nextID)
}

func scimError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]any{
		"schemas": []any{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	})
}

// agentView returns an agent with its linked applications filled in, as
// Verify computes them on read.
func (s *Server) agentView(a map[string]any) map[string]any {
	out := clone(a)
	var clients []any
	ids := make([]string, 0, len(s.apps))
	for id := range s.apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, appID := range ids {
		app := s.apps[appID]
		props := obj(obj(obj(app, "providers"), "oidc"), "properties")
		if str(props["entityType"]) != "agent" || str(props["entityId"]) != str(a["id"]) {
			continue
		}
		c := map[string]any{
			"issuer":    s.srv.URL + "/oauth2",
			"clientId":  props["clientId"],
			"display":   app["name"],
			"clientUri": s.srv.URL + "/v1.0/applications/" + appID,
		}
		var purposes []any
		tags, _ := app["tags"].([]any)
		for _, t := range tags {
			if p, ok := strings.CutPrefix(str(t), "purpose="); ok {
				purposes = append(purposes, p)
			}
		}
		if len(purposes) > 0 {
			c["purposes"] = purposes
		}
		clients = append(clients, c)
	}
	if len(clients) > 0 {
		out["oauthClients"] = clients
	}
	return out
}

func (s *Server) agentConflict(a map[string]any, selfID string) string {
	ext := map[string]bool{}
	for _, e := range strList(a["externalIds"]) {
		ext[e] = true
	}
	for id, o := range s.agents {
		if id == selfID {
			continue
		}
		if o["displayName"] == a["displayName"] {
			return "CSINH2002E Agent with same displayName already exists"
		}
		for _, e := range strList(o["externalIds"]) {
			if ext[e] {
				return "CSINH2002E Agent with same externalId already exists"
			}
		}
	}
	return ""
}

func strList(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, e := range l {
		out = append(out, str(e))
	}
	return out
}

func validAgent(a map[string]any) string {
	if len(strList(a["schemas"])) == 0 {
		return "CSINH1002E schemas is required"
	}
	if strings.TrimSpace(str(a["displayName"])) == "" || len(str(a["displayName"])) > 255 {
		return "CSINH2100E displayName is required and at most 255 characters"
	}
	if len(str(a["description"])) > 1024 {
		return "CSINH2101E description is at most 1024 characters"
	}
	if len(strList(a["externalIds"])) > 10 {
		return "CSINH2102E at most 10 externalIds"
	}
	if st, ok := a["status"]; ok && !agentStatuses[str(st)] {
		return "CSINH2103E invalid status"
	}
	return ""
}

func (s *Server) agentCollection(w http.ResponseWriter, r *http.Request, body []byte) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		var m []string
		if f := q.Get("filter"); f != "" {
			m = reAgentFilter.FindStringSubmatch(f)
			if m == nil || m[2] != "eq" {
				scimError(w, http.StatusBadRequest, "CSINH1201E Invalid search operator. Allowed: eq")
				return
			}
		}
		ids := make([]string, 0, len(s.agents))
		for id, a := range s.agents {
			if m != nil {
				var hit bool
				switch m[1] {
				case "externalId":
					for _, e := range strList(a["externalIds"]) {
						hit = hit || e == m[3]
					}
				default:
					hit = str(a[m[1]]) == m[3]
				}
				if !hit {
					continue
				}
			}
			ids = append(ids, id)
		}
		sort.Strings(ids)
		start, count := 1, 50
		if v, err := strconv.Atoi(q.Get("startIndex")); err == nil && v > 0 {
			start = v
		}
		if v, err := strconv.Atoi(q.Get("count")); err == nil && v >= 0 && v < 50 {
			count = v
		}
		page := []any{}
		for i := start - 1; i < len(ids) && i < start-1+count; i++ {
			page = append(page, s.agentView(s.agents[ids[i]]))
		}
		// Like Verify, totalResults is not the real total.
		writeJSON(w, http.StatusOK, map[string]any{
			"schemas":      []any{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": start - 1 + len(page),
			"startIndex":   start,
			"itemsPerPage": len(page),
			"Resources":    page,
		})
	case http.MethodPost:
		var a map[string]any
		if err := json.Unmarshal(body, &a); err != nil {
			scimError(w, http.StatusBadRequest, "CSINH1002E Invalid request payload")
			return
		}
		if msg := validAgent(a); msg != "" {
			scimError(w, http.StatusBadRequest, msg)
			return
		}
		if msg := s.agentConflict(a, ""); msg != "" {
			scimError(w, http.StatusConflict, msg)
			return
		}
		delete(a, "oauthClients")
		a["id"] = s.uuid()
		a["status"] = "UNDER_REVIEW" // always, whatever was sent
		a["createdBy"] = map[string]any{"value": ClientID, "display": "test API client"}
		s.agents[a["id"].(string)] = a
		writeJSON(w, http.StatusCreated, s.agentView(a))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func (s *Server) agent(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	a, ok := s.agents[id]
	if !ok {
		scimError(w, http.StatusNotFound, "CSINH2001E Agent not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.agentView(a))
	case http.MethodPut:
		var n map[string]any
		if err := json.Unmarshal(body, &n); err != nil {
			scimError(w, http.StatusBadRequest, "CSINH1002E Invalid request payload")
			return
		}
		if _, ok := n["status"]; !ok {
			n["status"] = "UNDER_REVIEW"
		}
		if msg := validAgent(n); msg != "" {
			scimError(w, http.StatusBadRequest, msg)
			return
		}
		if s.DenyAgentStatusChanges && n["status"] != a["status"] {
			scimError(w, http.StatusForbidden, "CSINH2506E Unauthorized status change")
			return
		}
		if msg := s.agentConflict(n, id); msg != "" {
			scimError(w, http.StatusConflict, msg)
			return
		}
		delete(n, "oauthClients")
		n["id"], n["createdBy"] = id, a["createdBy"]
		s.agents[id] = n
		writeJSON(w, http.StatusOK, s.agentView(n))
	case http.MethodPatch:
		var patch struct {
			Schemas    []string `json:"schemas"`
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value any    `json:"value"`
			} `json:"Operations"`
		}
		if err := json.Unmarshal(body, &patch); err != nil || len(patch.Schemas) == 0 || len(patch.Operations) == 0 {
			scimError(w, http.StatusBadRequest, "CSINH1002E Invalid request payload")
			return
		}
		next := clone(a)
		for _, op := range patch.Operations {
			if !agentPatchPaths[op.Path] {
				scimError(w, http.StatusBadRequest, "CSINH2113E Unknown operation path: "+op.Path)
				return
			}
			switch op.Op {
			case "add", "replace":
				next[op.Path] = op.Value
			case "remove":
				if op.Path == "displayName" {
					scimError(w, http.StatusBadRequest, "CSINH2100E displayName cannot be removed")
					return
				}
				delete(next, op.Path)
			default:
				scimError(w, http.StatusBadRequest, "CSINH1002E Invalid op "+op.Op)
				return
			}
		}
		if msg := validAgent(next); msg != "" {
			scimError(w, http.StatusBadRequest, msg)
			return
		}
		if s.DenyAgentStatusChanges && next["status"] != a["status"] {
			scimError(w, http.StatusForbidden, "CSINH2506E Unauthorized status change")
			return
		}
		if msg := s.agentConflict(next, id); msg != "" {
			scimError(w, http.StatusConflict, msg)
			return
		}
		s.agents[id] = next
		writeRaw(w, http.StatusNoContent, "")
	case http.MethodDelete:
		if _, linked := s.agentView(a)["oauthClients"]; linked {
			scimError(w, http.StatusConflict, "CSINH2401E Agent has attached OAuth clients and cannot be deleted")
			return
		}
		delete(s.agents, id)
		writeRaw(w, http.StatusNoContent, "")
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

// --- access policies (full documents), RAR types, CEL attributes -------------------------

// createPolicy stores a v5 policy. Like Verify, it rejects a rule with more than one condition of
// the same type, and returns the numeric ID.
func (s *Server) createPolicy(w http.ResponseWriter, body []byte) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["name"]) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "name is required"})
		return
	}
	for _, id := range sortedKeys(s.policies) {
		if s.policies[id] == str(doc["name"]) {
			writeJSON(w, http.StatusConflict, map[string]any{"messageId": "CSIBI0011E", "messageDescription": "policy name exists"})
			return
		}
	}
	s.nextID++
	id := strconv.Itoa(2000000 + s.nextID)
	n, _ := strconv.Atoi(id)
	doc["id"] = n
	fillDefaultAuthnMethods(doc)
	s.policies[id] = str(doc["name"])
	s.policyDocs[id] = doc
	writeJSON(w, http.StatusCreated, map[string]any{"id": n})
}

func (s *Server) policyDoc(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	doc, ok := s.policyDocs[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "policy " + id + " not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, doc)
	case http.MethodPut:
		var next map[string]any
		if err := json.Unmarshal(body, &next); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "bad body"})
			return
		}
		next["id"] = doc["id"]
		fillDefaultAuthnMethods(next)
		s.policyDocs[id] = next
		s.policies[id] = str(next["name"])
		writeJSON(w, http.StatusOK, next)
	case http.MethodDelete:
		delete(s.policyDocs, id)
		delete(s.policies, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func (s *Server) createAuthDetailType(w http.ResponseWriter, body []byte) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["type"]) == "" || str(doc["schema"]) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "type and schema are required"})
		return
	}
	var schemaDoc map[string]any
	if err := json.Unmarshal([]byte(str(doc["schema"])), &schemaDoc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "schema is not JSON"})
		return
	}
	id := base64.RawURLEncoding.EncodeToString([]byte(str(doc["type"])))
	if _, exists := s.authDetailTypes[id]; exists {
		writeJSON(w, http.StatusConflict, map[string]any{"messageDescription": "type exists"})
		return
	}
	doc["id"] = id
	s.authDetailTypes[id] = doc
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) authDetailType(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	doc, ok := s.authDetailTypes[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "type not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, doc)
	case http.MethodPut:
		var next map[string]any
		if err := json.Unmarshal(body, &next); err != nil || str(next["type"]) != str(doc["type"]) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "type cannot change"})
			return
		}
		next["id"] = id
		s.authDetailTypes[id] = next
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		delete(s.authDetailTypes, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

func (s *Server) createCustomAttr(w http.ResponseWriter, body []byte) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["name"]) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "name is required"})
		return
	}
	s.nextID++
	id := fmt.Sprintf("%08x-0000-4000-8000-%012x", s.nextID, s.nextID)
	doc["id"] = id
	s.customAttrs[id] = doc
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) customAttr(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	doc, ok := s.customAttrs[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "attribute not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, doc)
	case http.MethodPut:
		var next map[string]any
		if err := json.Unmarshal(body, &next); err != nil {
			writeJSON(w, http.StatusBadRequest, nil)
			return
		}
		next["id"] = id
		s.customAttrs[id] = next
		writeJSON(w, http.StatusOK, next)
	case http.MethodDelete:
		delete(s.customAttrs, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, nil)
	}
}

// fillDefaultAuthnMethods mimics Verify, which stores ["anyFactor"] for a rule sent with no
// authn methods (seen on a real tenant, 2026-12-17).
func fillDefaultAuthnMethods(doc map[string]any) {
	rules, _ := doc["rules"].([]any)
	for _, r := range rules {
		res, _ := r.(map[string]any)["result"].(map[string]any)
		if m, _ := res["authnMethods"].([]any); len(m) == 0 {
			res["authnMethods"] = []any{"anyFactor"}
		}
	}
}

// PolicyIDByName returns the ID of a policy created through the API, or "".
func (s *Server) PolicyIDByName(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range sortedKeys(s.policyDocs) {
		if str(s.policyDocs[id]["name"]) == name {
			return id
		}
	}
	return ""
}

// PolicyDoc returns a copy of a full access policy created through the API.
func (s *Server) PolicyDoc(id string) map[string]any { return s.get(s.policyDocs, id) }

// EditPolicyDoc changes a policy behind the provider's back (drift).
func (s *Server) EditPolicyDoc(id string, f func(map[string]any)) { s.edit(s.policyDocs, id, f) }

// AuthDetailType returns a copy of a RAR type by ID.
func (s *Server) AuthDetailType(id string) map[string]any { return s.get(s.authDetailTypes, id) }

// DeleteAuthDetailType removes a RAR type behind the provider's back.
func (s *Server) DeleteAuthDetailType(id string) { s.del(s.authDetailTypes, id) }

// CustomAttr returns a copy of a CEL attribute by ID.
func (s *Server) CustomAttr(id string) map[string]any { return s.get(s.customAttrs, id) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- shared signals: playbooks, event types, key service secrets, receiver streams -------------

// createPlaybook takes the console's multipart upload. Like Verify it needs reference and type on
// create and rejects a node input/output that is a string.
func (s *Server) createPlaybook(w http.ResponseWriter, r *http.Request, body []byte) {
	form, model, ok := parsePlaybookForm(w, r, body)
	if !ok {
		return
	}
	ref := form["reference"]
	if ref == "" || form["type"] != "event" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIBZ0017E", "details": "reference and type are required"})
		return
	}
	if _, exists := s.playbooks[ref]; exists {
		writeJSON(w, http.StatusConflict, map[string]any{"messageDescription": "playbook exists"})
		return
	}
	s.nextID++
	normaliseModel(model, ref)
	s.playbooks[ref] = map[string]any{"id": fmt.Sprintf("pb-%d", s.nextID), "reference": ref, "name": form["name"], "description": form["description"],
		"type": "event", "status": "draft", "model": model}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) publishPlaybook(w http.ResponseWriter, ref string) {
	pb, ok := s.playbooks[ref]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "no playbook"})
		return
	}
	if pb["status"] != "draft" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIBZ0069E", "messageDescription": "already published"})
		return
	}
	pb["status"] = "deployed"
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) playbook(w http.ResponseWriter, r *http.Request, body []byte, ref string) {
	pb, ok := s.playbooks[ref]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "no playbook"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, pb)
	case http.MethodPut:
		form, model, ok := parsePlaybookForm(w, r, body)
		if !ok {
			return
		}
		if form["reference"] != "" || form["type"] != "" || model["reference"] != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIBZ0017E", "details": "reference/type input is not supported for this operation."})
			return
		}
		normaliseModel(model, ref)
		pb["name"], pb["description"], pb["model"] = form["name"], form["description"], model
		writeJSON(w, http.StatusOK, map[string]any{"executionUrl": nil})
	case http.MethodDelete:
		delete(s.playbooks, ref)
		w.WriteHeader(http.StatusNoContent)
	}
}

// normaliseModel mimics Verify: it stores propertiesSchemaVersion as a number and adds the reference.
func normaliseModel(model map[string]any, ref string) {
	if v, ok := model["propertiesSchemaVersion"].(string); ok {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			model["propertiesSchemaVersion"] = f
		}
	}
	model["reference"] = ref
}

func parsePlaybookForm(w http.ResponseWriter, r *http.Request, body []byte) (map[string]string, map[string]any, bool) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "multipart expected"})
		return nil, nil, false
	}
	form := map[string]string{}
	for k, v := range r.MultipartForm.Value {
		form[k] = v[0]
	}
	f, _, err := r.FormFile("model")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "model file expected"})
		return nil, nil, false
	}
	raw, _ := io.ReadAll(f)
	var model map[string]any
	if err := json.Unmarshal(raw, &model); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "model is not JSON"})
		return nil, nil, false
	}
	nodes, _ := model["model"].([]any)
	for _, n := range nodes {
		nm, _ := n.(map[string]any)
		if _, isStr := nm["input"].(string); isStr {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageId": "CSIBZ0055E", "errors": []any{map[string]any{"messageDescription": "Mismatched datatype in 'input' property. Expected: Object, Found: String."}}})
			return nil, nil, false
		}
	}
	return form, model, true
}

func (s *Server) createEventType(w http.ResponseWriter, body []byte) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["eventTypeUri"]) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "eventTypeUri required"})
		return
	}
	for _, e := range s.eventTypes {
		if e["eventTypeUri"] == doc["eventTypeUri"] {
			writeJSON(w, http.StatusConflict, map[string]any{"messageDescription": "exists"})
			return
		}
	}
	for _, a := range doc["receivedEventActions"].([]any) {
		ref := str(a.(map[string]any)["action"].(map[string]any)["workflowId"])
		if _, ok := s.playbooks[ref]; !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "unknown workflowId " + ref})
			return
		}
	}
	s.nextID++
	id := fmt.Sprintf("ev-%d", s.nextID)
	doc["eventId"] = id
	s.eventTypes[id] = doc
	writeJSON(w, http.StatusCreated, map[string]any{"eventId": id})
}

// item serves GET/PUT/DELETE on a JSON document keyed by ID, keeping idKey on PUT.
func (s *Server) item(w http.ResponseWriter, r *http.Request, body []byte, store map[string]map[string]any, id, idKey string) {
	doc, ok := store[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"messageDescription": "not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, doc)
	case http.MethodPut:
		var next map[string]any
		if err := json.Unmarshal(body, &next); err != nil {
			writeJSON(w, http.StatusBadRequest, nil)
			return
		}
		next[idKey] = id
		for k, v := range doc { // server-set fields survive a PUT
			if _, set := next[k]; !set && (k == "status" || k == "createdAt") {
				next[k] = v
			}
		}
		store[id] = next
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		delete(store, id)
		w.WriteHeader(http.StatusNoContent)
	}
}

// createTokenType behaves like the tenant: 201, no body, the new ID in Location; names are unique.
func (s *Server) createTokenType(w http.ResponseWriter, body []byte) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["name"]) == "" || str(doc["issuer"]) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "name and issuer required"})
		return
	}
	for _, t := range s.tokenTypes {
		if t["name"] == doc["name"] {
			writeJSON(w, http.StatusConflict, map[string]any{"messageDescription": "exists"})
			return
		}
	}
	s.nextID++
	id := fmt.Sprintf("tt-%d", s.nextID)
	doc["id"] = id
	s.tokenTypes[id] = doc
	w.Header().Set("Location", s.srv.URL+"/oidc-mgmt/v1.0/sts/tokentypes/"+id)
	w.WriteHeader(http.StatusCreated)
}

// EditTokenType changes a stored token type, as if edited in the console.
func (s *Server) EditTokenType(id string, f func(map[string]any)) { s.edit(s.tokenTypes, id, f) }

// TokenTypeID returns the ID of the token type with that name ("" if none).
func (s *Server) TokenTypeID(name string) string { return s.findID(s.tokenTypes, "name", name) }

func (s *Server) createSecret(w http.ResponseWriter, body []byte, group string) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["name"]) == "" || str(doc["value"]) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "name and value required"})
		return
	}
	k := group + "/" + str(doc["name"])
	if _, exists := s.secrets[k]; exists {
		writeJSON(w, http.StatusConflict, nil)
		return
	}
	s.secrets[k] = doc
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) secret(w http.ResponseWriter, r *http.Request, body []byte, k string) {
	doc, ok := s.secrets[k]
	if !ok {
		writeJSON(w, http.StatusNotFound, nil)
		return
	}
	switch r.Method {
	case http.MethodGet: // like Verify: never the value
		writeJSON(w, http.StatusOK, map[string]any{"name": doc["name"], "groupName": doc["groupName"], "description": doc["description"], "type": doc["type"]})
	case http.MethodPut:
		var next map[string]any
		json.Unmarshal(body, &next)
		s.secrets[k] = next
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"messageId": "CSIAK4305E"})
	case http.MethodDelete:
		delete(s.secrets, k)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) createStream(w http.ResponseWriter, body []byte) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || str(doc["name"]) == "" {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	ref := obj(obj(doc, "authorizationScheme"), "attributes")["clientSecretRef"].(map[string]any)
	if _, ok := s.secrets[str(ref["group"])+"/"+str(ref["name"])]; !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"messageDescription": "client secret not found"})
		return
	}
	s.nextID++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", s.nextID)
	doc["id"], doc["status"] = id, "enabled"
	obj(obj(doc, "ssfStream"), "delivery")["endpoint_url"] = s.URL() + "/v1.0/ssf-rx/streams/" + id
	s.rxStreams[id] = doc
	writeJSON(w, http.StatusCreated, doc)
}

// Playbook returns a copy of a playbook by reference.
func (s *Server) Playbook(ref string) map[string]any { return s.get(s.playbooks, ref) }

// SecretDoc returns the stored secret including its value (mock-only, for assertions).
func (s *Server) SecretDoc(group, name string) map[string]any {
	return s.get(s.secrets, group+"/"+name)
}

// EditEventType changes an event type behind the provider's back.
func (s *Server) EditEventType(id string, f func(map[string]any)) { s.edit(s.eventTypes, id, f) }

// EventTypeIDByURI finds an event type's ID.
func (s *Server) EventTypeIDByURI(uri string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.eventTypes {
		if e["eventTypeUri"] == uri {
			return id
		}
	}
	return ""
}
