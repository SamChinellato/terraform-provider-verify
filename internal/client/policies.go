package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

const accessPoliciesPath = "/v5.0/policyvault/accesspolicy"

// AccessPolicy identifies an access policy.
type AccessPolicy struct {
	ID          string
	Name        string
	Description string
}

// FindAccessPolicyByName returns the access policy with the given name, or a
// 404 APIError if there is none. Needs the readAccessPolicies entitlement.
func (c *Client) FindAccessPolicyByName(ctx context.Context, name string) (*AccessPolicy, error) {
	for page := 1; ; page++ {
		var out struct {
			Total    int `json:"total"`
			Policies []struct {
				ID          flexibleID `json:"id"`
				Name        string     `json:"name"`
				Description string     `json:"description"`
			} `json:"policies"`
		}
		q := url.Values{"pagination": {fmt.Sprintf("limit=100&page=%d", page)}}
		if _, err := c.do(ctx, request{method: http.MethodGet, path: accessPoliciesPath, query: q}, &out); err != nil {
			return nil, err
		}
		for _, p := range out.Policies {
			if p.Name == name {
				return &AccessPolicy{ID: string(p.ID), Name: p.Name, Description: p.Description}, nil
			}
		}
		if len(out.Policies) < 100 || page*100 >= out.Total {
			return nil, &APIError{Method: http.MethodGet, Path: accessPoliciesPath, StatusCode: http.StatusNotFound, Body: "access policy " + name + " not found"}
		}
	}
}

// flexibleID accepts a JSON number or string, since policy IDs are numbers
// in this API but strings everywhere else.
type flexibleID string

func (n *flexibleID) UnmarshalJSON(b []byte) error {
	s := string(b)
	if u, err := strconv.Unquote(s); err == nil {
		s = u
	}
	*n = flexibleID(s)
	return nil
}
