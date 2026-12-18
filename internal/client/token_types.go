package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// STS token types: which external JWTs Verify accepts in a token exchange, and how it maps
// them to an identity. Round-tripped against a tenant (2026-12-18): POST returns 201 with no body
// and the new ID in Location; GET by ID; PUT replaces (204); PATCH is not supported; DELETE 204.
const tokenTypesPath = "/v1.0/sts/tokentypes"

// TokenTypeMapping says how Verify finds the identity a token belongs to.
type TokenTypeMapping struct {
	SubjectID  string `json:"subjectId"`            // claim holding the subject, e.g. sub
	SearchBy   string `json:"searchBy"`             // externalid (agents), uid, ...
	EntityType string `json:"entityType,omitempty"` // agent or user
	JITP       bool   `json:"jitp"`
}

// TokenType is one STS token type.
type TokenType struct {
	ID              string           `json:"id,omitempty"`
	Name            string           `json:"name"`
	Type            string           `json:"type"`
	Description     string           `json:"description,omitempty"`
	Issuer          string           `json:"issuer"`
	JWKSURI         string           `json:"jwksUri,omitempty"`
	IdentityMapping TokenTypeMapping `json:"identityMapping"`
	Validate        *tokenValidate   `json:"validate,omitempty"`
}

type tokenValidate struct {
	JWKSURI string `json:"jwksUri,omitempty"`
}

func (t TokenType) wire() TokenType {
	t.ID = ""
	if t.JWKSURI != "" {
		t.Validate = &tokenValidate{JWKSURI: t.JWKSURI}
	}
	return t
}

// CreateTokenType creates a token type and returns it as Verify stored it.
func (c *Client) CreateTokenType(ctx context.Context, t TokenType) (*TokenType, error) {
	resp, err := c.do(ctx, request{method: http.MethodPost, path: tokenTypesPath, contentType: contentTypeJSON, body: t.wire()}, nil)
	if err != nil {
		return nil, err
	}
	id := ""
	if resp != nil {
		id = path.Base(strings.TrimSuffix(resp.Header.Get("Location"), "/"))
	}
	if id == "" || id == "." || id == "tokentypes" {
		found, ferr := c.FindTokenTypeByName(ctx, t.Name)
		if ferr != nil {
			return nil, fmt.Errorf("created token type %q but could not find its ID: %w", t.Name, ferr)
		}
		return found, nil
	}
	return c.GetTokenType(ctx, id)
}

// GetTokenType reads one token type by ID.
func (c *Client) GetTokenType(ctx context.Context, id string) (*TokenType, error) {
	var out TokenType
	if _, err := c.do(ctx, request{method: http.MethodGet, path: tokenTypesPath + "/" + url.PathEscape(id)}, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		out.ID = id
	}
	return &out, nil
}

// FindTokenTypeByName returns the token type with that name, or a 404 APIError.
func (c *Client) FindTokenTypeByName(ctx context.Context, name string) (*TokenType, error) {
	var out struct {
		Items []TokenType `json:"ststokenTypes"`
	}
	if _, err := c.do(ctx, request{method: http.MethodGet, path: tokenTypesPath}, &out); err != nil {
		return nil, err
	}
	for i := range out.Items {
		if out.Items[i].Name == name {
			return &out.Items[i], nil
		}
	}
	return nil, &APIError{StatusCode: http.StatusNotFound, Body: "no token type named " + name}
}

// UpdateTokenType replaces a token type (Verify has no PATCH for these).
func (c *Client) UpdateTokenType(ctx context.Context, id string, t TokenType) (*TokenType, error) {
	if _, err := c.do(ctx, request{method: http.MethodPut, path: tokenTypesPath + "/" + url.PathEscape(id), contentType: contentTypeJSON, body: t.wire()}, nil); err != nil {
		return nil, err
	}
	return c.GetTokenType(ctx, id)
}

// DeleteTokenType removes a token type. A missing one is not an error.
func (c *Client) DeleteTokenType(ctx context.Context, id string) error {
	_, err := c.do(ctx, request{method: http.MethodDelete, path: tokenTypesPath + "/" + url.PathEscape(id)}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}
