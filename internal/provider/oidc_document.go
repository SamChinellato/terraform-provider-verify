package provider

import (
	"sort"
	"strconv"
	"strings"
)

// This file maps between the provider's view of an OIDC application
// (oidcSpec) and Verify's raw application document. It has no Terraform or
// HTTP dependencies so it can be unit tested on its own.

// grantTypeKeys maps provider grant type names to Verify's JSON keys.
var grantTypeKeys = map[string]string{
	"authorization_code":  "authorizationCode",
	"implicit":            "implicit",
	"client_credentials":  "clientCredentials",
	"password":            "ropc",
	"device_code":         "deviceFlow",
	"jwt_bearer":          "jwtBearer",
	"token_exchange":      "tokenExchange",
	"policy_auth":         "policyAuth",
	"pre_authorized_code": "preAuthorizedCode",
	"ciba":                "ciba",
}

// customOIDCTemplateID is Verify's template for a custom OpenID Connect
// application.
const customOIDCTemplateID = "998"

func grantTypeNames() []string {
	names := make([]string, 0, len(grantTypeKeys))
	for k := range grantTypeKeys {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// claim maps a Verify attribute into a token claim.
type claim struct {
	Name            string // target claim name, e.g. "groups"
	SourceID        string // Verify attribute ID (empty for a static value)
	Value           string // static JSON value, sent as function.custom (e.g. may_act)
	UpdateOnRefresh bool
}

type oidcSpec struct {
	Name               string
	Description        string
	TemplateID         string
	Enabled            bool
	VisibleOnLaunchpad bool
	ApplicationURL     string
	RedirectURIs       []string
	PostLogoutURIs     []string
	GrantTypes         []string
	RequirePKCE        bool
	ClientAuthMethod   string
	PublicClient       bool
	ConsentAction      string
	AccessTokenFormat  string
	Audiences          []string
	IncludeClientIDAud bool
	IDTokenSigningAlg  string
	AccessTokenExpiry  int64
	RefreshToken       bool
	RefreshTokenExpiry int64
	IDTokenClaims      []claim // ID token and userinfo
	AccessTokenClaims  []claim // JWT access token and introspect

	// Optional groups of settings. In apply, nil leaves them as they are.
	AccessPolicy  *accessPolicySpec
	ClientGroups  *clientGroupsSpec
	IntrospectBy  string // "" leaves introspectAuthorization as it is
	TokenExchange *tokenExchangeSpec
	AuthDetails   *authDetailsSpec
	CIBA          *cibaSpec

	// Read-only, filled by extract.
	ClientID     string
	ClientSecret string
}

type accessPolicySpec struct {
	ID         string
	GrantTypes []string // grants the policy also applies to, e.g. token_exchange
}

type clientGroupsSpec struct {
	TokenExchange []string
	Introspect    []string
}

type tokenExchangeSpec struct {
	SubjectTokenTypes   []string
	ActorTokenTypes     []string
	RequestedTokenTypes []string
	ActorTokenRequired  bool
	SkipDefaultMayAct   bool
	ActorCriteria       string // CEL expression; "" for none
}

type authDetailType struct {
	Type         string
	FilterOption string
}

type authDetailsSpec struct {
	Types         []authDetailType
	Restrict      bool
	IgnoreUnknown bool
}

type cibaSpec struct {
	DeliveryMode     string
	UserAuthChannels []string
	SupportUserCode  bool
	ProximityCheck   string
}

// policyGrantKeys maps provider names to the keys Verify uses in an access
// policy's grantTypes: the grant type keys plus refresh_token.
func policyGrantKey(name string) string {
	if name == "refresh_token" {
		return name
	}
	return grantTypeKeys[name]
}

func policyGrantName(key string) string {
	if key == "refresh_token" {
		return key
	}
	for name, k := range grantTypeKeys {
		if k == key {
			return name
		}
	}
	return key
}

const accessTokenType = "urn:ietf:params:oauth:token-type:access_token"

// newOIDCDocument returns the skeleton of a new custom OIDC application.
// apply fills in everything the provider manages.
func newOIDCDocument() map[string]any {
	grants := map[string]any{}
	for _, k := range grantTypeKeys {
		grants[k] = false
	}
	return map[string]any{
		"templateId":         customOIDCTemplateID,
		"applicationState":   true,
		"approvalRequired":   false,
		"signonState":        true,
		"visibleOnLaunchpad": false,
		"attributeMappings":  []any{},
		"providers": map[string]any{
			"sso":  map[string]any{"userOptions": "oidc"},
			"saml": map[string]any{"properties": map[string]any{"companyName": ""}},
			"oidc": map[string]any{
				"applicationUrl": "",
				"properties": map[string]any{
					"grantTypes":                 grants,
					"redirectUris":               []any{},
					"idTokenSigningAlg":          "RS256",
					"accessTokenExpiry":          3600,
					"refreshTokenExpiry":         86400,
					"renewRefreshTokenExpiry":    86400,
					"doNotGenerateClientSecret":  "false",
					"generateRefreshToken":       "false",
					"renewRefreshToken":          "true",
					"signIdToken":                "true",
					"sendAllKnownUserAttributes": "false",
					"idTokenEncryptAlg":          "none",
					"idTokenEncryptEnc":          "none",
					"additionalConfig":           map[string]any{"oidcv3": true, "useUserDefaultEntitlements": false},
				},
				"token": map[string]any{
					"accessTokenType":   "default",
					"audiences":         []any{},
					"attributeMappings": []any{},
				},
				"grantProperties":         map[string]any{"generateDeviceFlowQRCode": "false"},
				"requirePkceVerification": "true",
				// Match the console: tokens carry only the entitlements
				// granted to the application, not users' defaults.
				"restrictEntitlements": true,
				"scopes":               []any{},
				"entitlements":         []any{},
			},
		},
	}
}

// apply writes spec into doc, leaving fields the provider does not manage
// alone.
func apply(doc map[string]any, s *oidcSpec) {
	doc["name"] = s.Name
	doc["description"] = s.Description
	if s.TemplateID != "" {
		doc["templateId"] = s.TemplateID
	}
	doc["applicationState"] = s.Enabled
	doc["visibleOnLaunchpad"] = s.VisibleOnLaunchpad

	oidc := obj(obj(doc, "providers"), "oidc")
	props := obj(oidc, "properties")
	token := obj(oidc, "token")
	extra := obj(props, "additionalConfig")

	oidc["applicationUrl"] = s.ApplicationURL
	props["redirectUris"] = toAnySlice(s.RedirectURIs)
	extra["logoutRedirectURIs"] = toAnySlice(s.PostLogoutURIs)

	grants := obj(props, "grantTypes")
	enabled := map[string]bool{}
	for _, g := range s.GrantTypes {
		enabled[grantTypeKeys[g]] = true
	}
	for _, key := range grantTypeKeys {
		setFlag(grants, key, enabled[key], false)
	}

	// Verify rejects token exchange without token types. When none are set
	// and the token_exchange block is not used, use the console's defaults.
	keys := []string{"subjectTokenTypes", "actorTokenTypes", "requestedTokenTypes"}
	if enabled["tokenExchange"] && s.TokenExchange == nil &&
		len(strSlice(extra[keys[0]]))+len(strSlice(extra[keys[1]]))+len(strSlice(extra[keys[2]])) == 0 {
		for _, key := range keys {
			extra[key] = []any{accessTokenType}
		}
	}

	setFlag(oidc, "requirePkceVerification", s.RequirePKCE, true)
	setFlag(props, "doNotGenerateClientSecret", s.PublicClient, true)
	setFlag(props, "generateRefreshToken", s.RefreshToken, true)
	extra["clientAuthMethod"] = s.ClientAuthMethod
	if s.ConsentAction != "" {
		oidc["consentAction"] = s.ConsentAction
	}
	props["idTokenSigningAlg"] = s.IDTokenSigningAlg
	props["accessTokenExpiry"] = s.AccessTokenExpiry
	props["refreshTokenExpiry"] = s.RefreshTokenExpiry

	token["accessTokenType"] = s.AccessTokenFormat
	audiences := append([]string{}, s.Audiences...)
	if s.IncludeClientIDAud {
		if id, _ := props["clientId"].(string); id != "" && !contains(audiences, id) {
			audiences = append(audiences, id)
		}
	}
	token["audiences"] = toAnySlice(audiences)

	applyOptional(doc, extra, s)

	doc["attributeMappings"] = claimMappings(s.IDTokenClaims)
	token["attributeMappings"] = claimMappings(s.AccessTokenClaims)
	extra["refreshAttributeMapClaimNames"] = toAnySlice(refreshNames(s.IDTokenClaims))
	extra["refreshIntrospectMapClaimNames"] = toAnySlice(refreshNames(s.AccessTokenClaims))
}

// extract reads an application document into a spec. includeClientIDAud is
// taken from configuration because Verify has no such flag: when set, the
// application's own client ID is removed from the returned audiences.
func extract(doc map[string]any, includeClientIDAud bool) *oidcSpec {
	oidc := obj(obj(doc, "providers"), "oidc")
	props := obj(oidc, "properties")
	token := obj(oidc, "token")
	extra := obj(props, "additionalConfig")

	s := &oidcSpec{
		Name:               str(doc["name"]),
		Description:        strings.TrimSpace(str(doc["description"])),
		TemplateID:         str(doc["templateId"]),
		Enabled:            flag(doc["applicationState"]),
		VisibleOnLaunchpad: flag(doc["visibleOnLaunchpad"]),
		ApplicationURL:     str(oidc["applicationUrl"]),
		RedirectURIs:       strSlice(props["redirectUris"]),
		PostLogoutURIs:     strSlice(extra["logoutRedirectURIs"]),
		RequirePKCE:        flag(oidc["requirePkceVerification"]),
		ClientAuthMethod:   str(extra["clientAuthMethod"]),
		PublicClient:       flag(props["doNotGenerateClientSecret"]),
		ConsentAction:      str(oidc["consentAction"]),
		AccessTokenFormat:  str(token["accessTokenType"]),
		IncludeClientIDAud: includeClientIDAud,
		IDTokenSigningAlg:  str(props["idTokenSigningAlg"]),
		AccessTokenExpiry:  num(props["accessTokenExpiry"]),
		RefreshToken:       flag(props["generateRefreshToken"]),
		RefreshTokenExpiry: num(props["refreshTokenExpiry"]),
		ClientID:           str(props["clientId"]),
		ClientSecret:       str(props["clientSecret"]),
	}

	grants := obj(props, "grantTypes")
	for _, name := range grantTypeNames() {
		if flag(grants[grantTypeKeys[name]]) {
			s.GrantTypes = append(s.GrantTypes, name)
		}
	}
	extractOptional(doc, extra, s)

	for _, a := range strSlice(token["audiences"]) {
		if includeClientIDAud && a == s.ClientID {
			continue
		}
		s.Audiences = append(s.Audiences, a)
	}

	s.IDTokenClaims = readClaims(doc["attributeMappings"], strSlice(extra["refreshAttributeMapClaimNames"]))
	s.AccessTokenClaims = readClaims(token["attributeMappings"], strSlice(extra["refreshIntrospectMapClaimNames"]))
	return s
}

const (
	entityTypeAgent  = "agent"
	purposeTagPrefix = "purpose="
)

// applyOptional writes the optional groups of settings that are set.
func applyOptional(doc, extra map[string]any, s *oidcSpec) {
	if p := s.AccessPolicy; p != nil {
		grants := make([]any, 0, len(p.GrantTypes))
		for _, g := range p.GrantTypes {
			grants = append(grants, map[string]any{policyGrantKey(g): true})
		}
		doc["authPolicy"] = map[string]any{"id": p.ID, "grantTypes": grants}
	}
	if g := s.ClientGroups; g != nil {
		extra["clientGroups"] = map[string]any{
			"tokenExchange": toAnySlice(g.TokenExchange),
			"introspect":    toAnySlice(g.Introspect),
		}
	}
	if s.IntrospectBy != "" {
		extra["introspectAuthorization"] = s.IntrospectBy
	}
	if t := s.TokenExchange; t != nil {
		extra["subjectTokenTypes"] = toAnySlice(t.SubjectTokenTypes)
		extra["actorTokenTypes"] = toAnySlice(t.ActorTokenTypes)
		extra["requestedTokenTypes"] = toAnySlice(t.RequestedTokenTypes)
		extra["actorTokenRequired"] = t.ActorTokenRequired
		extra["skipDefaultMayActValidation"] = t.SkipDefaultMayAct
		if t.ActorCriteria != "" {
			extra["actorCriteria"] = map[string]any{"expr": t.ActorCriteria}
		} else {
			delete(extra, "actorCriteria")
		}
	}
	if a := s.AuthDetails; a != nil {
		types := make([]any, 0, len(a.Types))
		for _, t := range a.Types {
			types = append(types, map[string]any{"type": t.Type, "filterOption": t.FilterOption})
		}
		extra["authDetailTypes"] = types
		extra["restrictAuthDetailTypes"] = a.Restrict
		extra["ignoreUnknownAuthDetailTypes"] = a.IgnoreUnknown
	}
	if c := s.CIBA; c != nil {
		extra["backchannelSettings"] = map[string]any{
			"deliveryMode":     c.DeliveryMode,
			"userAuthChannels": toAnySlice(c.UserAuthChannels),
			"supportUserCode":  c.SupportUserCode,
			"proximityCheck":   c.ProximityCheck,
		}
	}
}

// extractOptional reads every optional group of settings, using Verify's
// defaults for anything missing.
func extractOptional(doc, extra map[string]any, s *oidcSpec) {
	policy := obj(doc, "authPolicy")
	s.AccessPolicy = &accessPolicySpec{ID: str(policy["id"])}
	grants, _ := policy["grantTypes"].([]any)
	for _, g := range grants {
		m, _ := g.(map[string]any)
		for k, v := range m {
			if flag(v) {
				s.AccessPolicy.GrantTypes = append(s.AccessPolicy.GrantTypes, policyGrantName(k))
			}
		}
	}
	sort.Strings(s.AccessPolicy.GrantTypes)
	if len(policy) == 0 {
		delete(doc, "authPolicy")
	}

	groups := obj(extra, "clientGroups")
	s.ClientGroups = &clientGroupsSpec{
		TokenExchange: strSlice(groups["tokenExchange"]),
		Introspect:    strSlice(groups["introspect"]),
	}
	if len(groups) == 0 {
		delete(extra, "clientGroups")
	}
	s.IntrospectBy = str(extra["introspectAuthorization"])

	criteria, _ := extra["actorCriteria"].(map[string]any)
	s.TokenExchange = &tokenExchangeSpec{
		SubjectTokenTypes:   strSlice(extra["subjectTokenTypes"]),
		ActorTokenTypes:     strSlice(extra["actorTokenTypes"]),
		RequestedTokenTypes: strSlice(extra["requestedTokenTypes"]),
		ActorTokenRequired:  flag(extra["actorTokenRequired"]),
		SkipDefaultMayAct:   flag(extra["skipDefaultMayActValidation"]),
		ActorCriteria:       str(criteria["expr"]),
	}

	s.AuthDetails = &authDetailsSpec{
		Restrict:      flagOr(extra["restrictAuthDetailTypes"], true),
		IgnoreUnknown: flagOr(extra["ignoreUnknownAuthDetailTypes"], true),
		Types:         []authDetailType{},
	}
	types, _ := extra["authDetailTypes"].([]any)
	for _, t := range types {
		m, _ := t.(map[string]any)
		s.AuthDetails.Types = append(s.AuthDetails.Types, authDetailType{Type: str(m["type"]), FilterOption: str(m["filterOption"])})
	}

	bc := obj(extra, "backchannelSettings")
	s.CIBA = &cibaSpec{
		DeliveryMode:     strOr(bc["deliveryMode"], "poll"),
		UserAuthChannels: strSlice(bc["userAuthChannels"]),
		SupportUserCode:  flag(bc["supportUserCode"]),
		ProximityCheck:   strOr(bc["proximityCheck"], "disabled"),
	}
	if len(bc) == 0 {
		delete(extra, "backchannelSettings")
	}
}

func flagOr(v any, def bool) bool {
	if v == nil {
		return def
	}
	return flag(v)
}

func strOr(v any, def string) string {
	if s := str(v); s != "" {
		return s
	}
	return def
}

// setAgentLink links an application document to an agent, or unlinks it
// when agentID is empty. Purposes are kept as "purpose=<x>" application
// tags; other tags are left alone.
func setAgentLink(doc map[string]any, agentID string, purposes []string) {
	props := obj(obj(obj(doc, "providers"), "oidc"), "properties")
	if agentID != "" {
		props["entityType"] = entityTypeAgent
		props["entityId"] = agentID
	} else if str(props["entityType"]) == entityTypeAgent {
		delete(props, "entityType")
		delete(props, "entityId")
	}

	_, hasTags := doc["tags"]
	tags := []string{}
	for _, t := range strSlice(doc["tags"]) {
		if !strings.HasPrefix(t, purposeTagPrefix) {
			tags = append(tags, t)
		}
	}
	for _, p := range purposes {
		tags = append(tags, purposeTagPrefix+p)
	}
	if hasTags || len(tags) > 0 {
		doc["tags"] = toAnySlice(tags)
	}
}

// agentLink reads the agent an application document is linked to and the
// link's purposes.
func agentLink(doc map[string]any) (agentID string, purposes []string) {
	props := obj(obj(obj(doc, "providers"), "oidc"), "properties")
	if str(props["entityType"]) == entityTypeAgent {
		agentID = str(props["entityId"])
	}
	for _, t := range strSlice(doc["tags"]) {
		if p, ok := strings.CutPrefix(t, purposeTagPrefix); ok {
			purposes = append(purposes, p)
		}
	}
	sort.Strings(purposes)
	return agentID, purposes
}

func claimMappings(claims []claim) []any {
	out := make([]any, 0, len(claims))
	for _, c := range claims {
		if c.Value != "" {
			out = append(out, map[string]any{"targetName": c.Name, "function": map[string]any{"custom": c.Value}})
			continue
		}
		out = append(out, map[string]any{"targetName": c.Name, "sourceId": c.SourceID})
	}
	return out
}

func refreshNames(claims []claim) []string {
	var out []string
	for _, c := range claims {
		if c.UpdateOnRefresh {
			out = append(out, c.Name)
		}
	}
	return out
}

func readClaims(mappings any, refresh []string) []claim {
	list, _ := mappings.([]any)
	out := make([]claim, 0, len(list))
	for _, m := range list {
		mm, _ := m.(map[string]any)
		name := str(mm["targetName"])
		if name == "" {
			continue
		}
		value := ""
		if f, ok := mm["function"].(map[string]any); ok {
			value = str(f["custom"])
		}
		out = append(out, claim{Name: name, SourceID: str(mm["sourceId"]), Value: value, UpdateOnRefresh: contains(refresh, name)})
	}
	return out
}

// obj returns m[key] as a map, creating it if it is missing.
func obj(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	v := map[string]any{}
	m[key] = v
	return v
}

// setFlag writes a boolean, matching the existing value's representation.
// Verify stores many flags as the strings "true"/"false". When the key is
// missing, asString picks the representation.
func setFlag(m map[string]any, key string, v bool, asString bool) {
	switch m[key].(type) {
	case bool:
		m[key] = v
	case string:
		m[key] = strconv.FormatBool(v)
	default:
		if asString {
			m[key] = strconv.FormatBool(v)
		} else {
			m[key] = v
		}
	}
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

func num(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case int:
		return int64(t)
	case int64:
		return t
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	}
	return 0
}

func strSlice(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

func toAnySlice(s []string) []any {
	out := make([]any, 0, len(s))
	for _, v := range s {
		out = append(out, v)
	}
	return out
}

func contains(list []string, v string) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}
