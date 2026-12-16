package client

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
)

// --- Authorization detail types (RAR, RFC 9396) -----------------------------------------

// authDetailTypesPath is the OIDC management API for RAR types. The /v1.0 alias exists on some
// tenants; the oidc-mgmt path is what the admin console uses.
const authDetailTypesPath = "/oidc-mgmt/v1.0/auth-detail-types"

// AuthDetailType is a RAR type an OIDC application may request. Schema is a JSON Schema string.
type AuthDetailType struct {
	ID          string `json:"id,omitempty"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Schema      string `json:"schema"`
	InlineMode  bool   `json:"inlineMode"`
	// Fields Verify requires on create; kept at the console defaults.
	UseCustomMapping  bool   `json:"useCustomMapping"`
	SignatureStrategy string `json:"signatureStrategy"`
	ConsentLabel      string `json:"consentLabel"`
	ConsentInlineText string `json:"consentInlineText,omitempty"`
}

// The console's default consent text ("$OIDC_AUTHDETAIL_LABEL_STDTITLE$<br/>$OIDC_AUTHDETAIL_LABEL_STDID$ {ad.identifier}").
var defaultConsentInlineText = base64.RawURLEncoding.EncodeToString([]byte("$OIDC_AUTHDETAIL_LABEL_STDTITLE$<br/>$OIDC_AUTHDETAIL_LABEL_STDID$ {ad.identifier}"))

// AuthDetailTypeID is how Verify identifies a RAR type: the base64url of its type URN.
func AuthDetailTypeID(typeURN string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(typeURN))
}

func (t *AuthDetailType) withDefaults() {
	if t.SignatureStrategy == "" {
		t.SignatureStrategy = "full_hash"
	}
	if t.ConsentInlineText == "" {
		t.ConsentInlineText = defaultConsentInlineText
	}
}

// CreateAuthDetailType registers a RAR type and returns it as stored.
func (c *Client) CreateAuthDetailType(ctx context.Context, t AuthDetailType) (*AuthDetailType, error) {
	t.withDefaults()
	t.ID = ""
	if _, err := c.do(ctx, request{method: http.MethodPost, path: authDetailTypesPath, contentType: contentTypeJSON, body: t}, nil); err != nil {
		return nil, err
	}
	return c.GetAuthDetailType(ctx, AuthDetailTypeID(t.Type))
}

// GetAuthDetailType reads one RAR type by ID (base64url of the type URN).
func (c *Client) GetAuthDetailType(ctx context.Context, id string) (*AuthDetailType, error) {
	var out AuthDetailType
	if _, err := c.do(ctx, request{method: http.MethodGet, path: authDetailTypesPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		out.ID = id
	}
	return &out, nil
}

// UpdateAuthDetailType replaces a RAR type's description and schema. The type URN can't change.
func (c *Client) UpdateAuthDetailType(ctx context.Context, id string, t AuthDetailType) (*AuthDetailType, error) {
	t.withDefaults()
	t.ID = id
	if _, err := c.do(ctx, request{method: http.MethodPut, path: authDetailTypesPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: t}, nil); err != nil {
		return nil, err
	}
	return c.GetAuthDetailType(ctx, id)
}

// DeleteAuthDetailType removes a RAR type. A missing type is not an error.
func (c *Client) DeleteAuthDetailType(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: authDetailTypesPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// --- Custom (CEL) attributes ------------------------------------------------------------

// CustomAttribute is a computed attribute whose value comes from a CEL function. Access policies
// test it by ID (customAttributes conditions).
type CustomAttribute struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	SourceType  string   `json:"sourceType"`
	Datatype    string   `json:"datatype"`
	Tags        []string `json:"tags"`
	Function    struct {
		Custom string `json:"custom"`
	} `json:"function"`
}

// CreateCustomAttribute creates a CEL attribute and returns it as stored.
func (c *Client) CreateCustomAttribute(ctx context.Context, a CustomAttribute) (*CustomAttribute, error) {
	a.ID = ""
	var out struct {
		ID string `json:"id"`
	}
	if _, err := c.do(ctx, request{method: http.MethodPost, path: attributesPath, contentType: contentTypeJSON, body: a}, &out); err != nil {
		return nil, err
	}
	return c.GetCustomAttribute(ctx, out.ID)
}

// GetCustomAttribute reads an attribute by ID.
func (c *Client) GetCustomAttribute(ctx context.Context, id string) (*CustomAttribute, error) {
	var out CustomAttribute
	if _, err := c.do(ctx, request{method: http.MethodGet, path: attributesPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		return nil, &APIError{Method: http.MethodGet, Path: attributesPath, StatusCode: http.StatusNotFound, Body: "attribute " + id + " not found"}
	}
	return &out, nil
}

// UpdateCustomAttribute replaces an attribute.
func (c *Client) UpdateCustomAttribute(ctx context.Context, id string, a CustomAttribute) (*CustomAttribute, error) {
	a.ID = id
	if _, err := c.do(ctx, request{method: http.MethodPut, path: attributesPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: a}, nil); err != nil {
		return nil, err
	}
	return c.GetCustomAttribute(ctx, id)
}

// DeleteCustomAttribute removes an attribute. A missing attribute is not an error.
func (c *Client) DeleteCustomAttribute(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: attributesPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// --- Access policies (v5 policy vault) -----------------------------------------------------

// PolicyRule is one rule of an access policy, in evaluation order. A rule with no conditions
// matches everything (use it last, as the default).
type PolicyRule struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	AlwaysRun   bool              `json:"alwaysRun"`
	FirstFactor bool              `json:"firstFactor"`
	Conditions  []PolicyCondition `json:"conditions"`
	Result      PolicyResult      `json:"result"`
}

// PolicyCondition is a customAttributes condition: every listed attribute must match.
type PolicyCondition struct {
	Type             string                 `json:"type"`
	CustomAttributes []PolicyAttributeMatch `json:"customAttributes,omitempty"`
}

// PolicyAttributeMatch tests one attribute (by ID for customAttributes).
type PolicyAttributeMatch struct {
	Name   string   `json:"name"`
	OpCode string   `json:"opCode"`
	Values []string `json:"values"`
}

// PolicyResult is what a matching rule does.
type PolicyResult struct {
	Action            string   `json:"action"` // ACTION_ALLOW | ACTION_DENY | ACTION_MFA_ALWAYS | ACTION_MFA_PER_SESSION
	ServerSideActions []string `json:"serverSideActions"`
	AuthnMethods      []string `json:"authnMethods"`
}

// FullAccessPolicy is an access policy with its rules.
type FullAccessPolicy struct {
	ID          string
	Name        string
	Description string
	Rules       []PolicyRule
}

type policyBody struct {
	ID                  string         `json:"id,omitempty"`
	Name                string         `json:"name"`
	Description         string         `json:"description"`
	ContainsFirstFactor bool           `json:"containsFirstFactor"`
	Rules               []PolicyRule   `json:"rules"`
	Meta                map[string]any `json:"meta"`
}

func newPolicyBody(p FullAccessPolicy) policyBody {
	return policyBody{
		Name: p.Name, Description: p.Description, Rules: p.Rules,
		Meta: map[string]any{
			"state": "ACTIVE", "schema": "urn:access:policy:5.0:schema", "label": "terraform",
			"scope": []string{"administrators"}, "enforcementType": "fedSSO", "tenantDefaultPolicy": false,
		},
	}
}

// CreateAccessPolicy creates an access policy and returns it as stored.
func (c *Client) CreateAccessPolicy(ctx context.Context, p FullAccessPolicy) (*FullAccessPolicy, error) {
	var out struct {
		ID flexibleID `json:"id"`
	}
	if _, err := c.do(ctx, request{method: http.MethodPost, path: accessPoliciesPath, contentType: contentTypeJSON, body: newPolicyBody(p)}, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		found, err := c.FindAccessPolicyByName(ctx, p.Name)
		if err != nil {
			return nil, fmt.Errorf("access policy created but its ID was not returned: %w", err)
		}
		out.ID = flexibleID(found.ID)
	}
	return c.GetAccessPolicy(ctx, string(out.ID))
}

// GetAccessPolicy reads an access policy and its rules.
func (c *Client) GetAccessPolicy(ctx context.Context, id string) (*FullAccessPolicy, error) {
	var out struct {
		ID          flexibleID   `json:"id"`
		Name        string       `json:"name"`
		Description string       `json:"description"`
		Rules       []PolicyRule `json:"rules"`
	}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: accessPoliciesPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	return &FullAccessPolicy{ID: string(out.ID), Name: out.Name, Description: out.Description, Rules: out.Rules}, nil
}

// UpdateAccessPolicy replaces an access policy's name, description and rules (a new revision).
func (c *Client) UpdateAccessPolicy(ctx context.Context, id string, p FullAccessPolicy) (*FullAccessPolicy, error) {
	b := newPolicyBody(p)
	b.ID = id
	if _, err := c.do(ctx, request{method: http.MethodPut, path: accessPoliciesPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: b}, nil); err != nil {
		return nil, err
	}
	return c.GetAccessPolicy(ctx, id)
}

// DeleteAccessPolicy removes an access policy. A missing policy is not an error.
func (c *Client) DeleteAccessPolicy(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: accessPoliciesPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}
