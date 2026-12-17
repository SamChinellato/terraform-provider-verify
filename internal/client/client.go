// Package client is a small HTTP client for the IBM Verify SaaS REST APIs used
// by the provider. It authenticates with an API client using the OAuth 2.0
// client credentials grant and refreshes the access token automatically.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const (
	contentTypeJSON = "application/json"
	contentTypeSCIM = "application/scim+json"

	maxAttempts = 4
)

// Client talks to a single IBM Verify tenant.
type Client struct {
	baseURL   string
	http      *http.Client
	userAgent string
	retryBase time.Duration

	appLocks sync.Map // application ID -> *sync.Mutex

	attrMu    sync.Mutex
	attrCache map[string]string // "id:<id>" or "name:<name>" -> attribute ID
	attrNames map[string]string // attribute ID -> attribute name
}

// Config holds the settings needed to build a Client.
type Config struct {
	// Tenant is the tenant hostname, e.g. "mytenant.verify.ibm.com". A scheme
	// and trailing slash are tolerated and stripped.
	Tenant       string
	ClientID     string
	ClientSecret string
	UserAgent    string

	// HTTPClient is the transport used for both token and API requests.
	// Defaults to a client with a 60s timeout.
	HTTPClient *http.Client

	// RetryBaseDelay is the first retry delay; later retries double it.
	// Defaults to one second.
	RetryBaseDelay time.Duration
}

// New returns a Client. No network calls are made until the first request.
func New(cfg Config) (*Client, error) {
	host := NormalizeTenant(cfg.Tenant)
	if host == "" {
		return nil, errors.New("tenant must not be empty")
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("client_id and client_secret must not be empty")
	}

	baseURL := "https://" + host
	if strings.HasPrefix(cfg.Tenant, "http://") {
		// Only used by tests against a local server.
		baseURL = "http://" + host
	}

	base := cfg.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: 60 * time.Second}
	}

	cc := clientcredentials.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		TokenURL:     baseURL + "/oauth2/token",
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	// The token source outlives any single request, so it gets its own
	// context rather than a request-scoped one.
	tokenCtx := context.WithValue(context.Background(), oauth2.HTTPClient, base)
	httpClient := oauth2.NewClient(tokenCtx, cc.TokenSource(tokenCtx))
	httpClient.Timeout = base.Timeout

	retryBase := cfg.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = time.Second
	}

	return &Client{
		baseURL:   baseURL,
		retryBase: retryBase,
		http:      httpClient,
		userAgent: cfg.UserAgent,
		attrCache: map[string]string{},
		attrNames: map[string]string{},
	}, nil
}

// NormalizeTenant strips any scheme, path and trailing slash from a tenant.
func NormalizeTenant(tenant string) string {
	t := strings.TrimSpace(tenant)
	t = strings.TrimPrefix(t, "https://")
	t = strings.TrimPrefix(t, "http://")
	if i := strings.Index(t, "/"); i >= 0 {
		t = t[:i]
	}
	return t
}

// BaseURL returns the tenant base URL, e.g. "https://mytenant.verify.ibm.com".
func (c *Client) BaseURL() string { return c.baseURL }

// APIError is returned for any non-2xx response.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("verify API %s %s returned %d: %s", e.Method, e.Path, e.StatusCode, strings.TrimSpace(e.Body))
}

// IsNotFound reports whether err is a 404 from the API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

type request struct {
	method      string
	path        string
	query       url.Values
	contentType string
	headers     map[string]string
	body        any
}

// do sends a request, retrying on rate limiting and transient server errors,
// and decodes a JSON response into out when out is non-nil.
func (c *Client) do(ctx context.Context, r request, out any) (*http.Response, error) {
	var payload []byte
	if raw, ok := r.body.(rawBody); ok {
		payload = raw // already encoded (e.g. multipart); sent as is
	} else if r.body != nil {
		var err error
		if payload, err = json.Marshal(r.body); err != nil {
			return nil, fmt.Errorf("encoding request body: %w", err)
		}
	}

	u := c.baseURL + r.path
	if len(r.query) > 0 {
		u += "?" + r.query.Encode()
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, r.method, u, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		accept := contentTypeJSON
		if r.contentType == contentTypeSCIM {
			accept = contentTypeSCIM + ", " + contentTypeJSON
		}
		req.Header.Set("Accept", accept)
		if payload != nil {
			req.Header.Set("Content-Type", r.contentType)
		}
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		for k, v := range r.headers {
			req.Header.Set(k, v)
		}

		resp, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("verify API %s %s: %w", r.method, r.path, err)
		}
		respBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("reading response from %s %s: %w", r.method, r.path, err)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(bytes.TrimSpace(respBody)) > 0 {
				if err := json.Unmarshal(respBody, out); err != nil {
					return resp, fmt.Errorf("decoding response from %s %s: %w", r.method, r.path, err)
				}
			}
			return resp, nil
		}

		lastErr = &APIError{Method: r.method, Path: r.path, StatusCode: resp.StatusCode, Body: string(respBody)}
		if !retryable(resp.StatusCode) || attempt == maxAttempts {
			return resp, lastErr
		}
		select {
		case <-ctx.Done():
			return resp, ctx.Err()
		case <-time.After(backoff(c.retryBase, attempt, resp.Header.Get("Retry-After"))):
		}
	}
	return nil, lastErr
}

// Probe makes a GET request to path and reports whether it succeeds with a
// JSON response.
func (c *Client) Probe(ctx context.Context, path string) error {
	var out json.RawMessage
	_, err := c.do(ctx, request{method: http.MethodGet, path: path, contentType: contentTypeSCIM}, &out)
	return err
}

func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func backoff(base time.Duration, attempt int, retryAfter string) time.Duration {
	if d, err := time.ParseDuration(retryAfter + "s"); err == nil && d > 0 && d < time.Minute {
		return d
	}
	return base << (attempt - 1)
}
