package snyk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
)

const (
	headerAuthorization = "Authorization"
	headerAccept        = "Accept"
	headerContentType   = "Content-Type"

	mediaTypeJSONAPI = "application/vnd.api+json"
)

// Authenticator supplies Authorization headers for Snyk REST requests.
type Authenticator interface {
	Authorize(ctx context.Context, req *http.Request) error
}

// Client calls the Snyk REST API for a single tenant.
type Client struct {
	Tenant                    string
	APIVersion                string
	IssuesAPIVersion          string
	CodeIssueDetailAPIVersion string
	HTTP                      *httpx.Client
	auth                      Authenticator
	baseURL                   *url.URL
}

// NewClientWithAuth builds a Snyk REST client with pluggable authentication.
func NewClientWithAuth(tenant, apiVersion string, httpClient *httpx.Client, auth Authenticator) (*Client, error) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return nil, fmt.Errorf("snyk: tenant is required")
	}
	if auth == nil {
		return nil, fmt.Errorf("snyk: authenticator is required")
	}
	if apiVersion == "" {
		return nil, fmt.Errorf("snyk: api version is required")
	}

	base, err := NormalizeAPIBase(tenant)
	if err != nil {
		return nil, err
	}

	if httpClient == nil {
		httpClient = httpx.NewClient(httpx.NewLimiter(60, 5))
	}

	return &Client{
		Tenant:     APIHost(base),
		APIVersion: apiVersion,
		HTTP:       httpClient,
		auth:       auth,
		baseURL:    base,
	}, nil
}

// NewAuthenticator builds an Authenticator from resolved config auth.
func NewAuthenticator(cfg config.SnykAuth, httpClient *httpx.Client) (Authenticator, error) {
	switch {
	case cfg.OAuthClientID != "" && cfg.OAuthClientSecret != "":
		if cfg.OAuthTokenURL == "" {
			return nil, fmt.Errorf("snyk: oauth token URL is required")
		}
		return &oauthClientCredentials{
			tokenURL:     cfg.OAuthTokenURL,
			clientID:     cfg.OAuthClientID,
			clientSecret: cfg.OAuthClientSecret,
			http:         httpClient,
		}, nil
	case cfg.BearerToken != "":
		return &bearerToken{token: cfg.BearerToken}, nil
	case cfg.APIToken != "":
		return &apiToken{token: cfg.APIToken}, nil
	default:
		return nil, fmt.Errorf("snyk: no credentials configured")
	}
}

func (c *Client) newRequest(ctx context.Context, method, path string, query url.Values) (*http.Request, error) {
	u := *c.baseURL
	u.Path = strings.TrimSuffix(c.baseURL.Path, "/") + path
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if err := c.auth.Authorize(ctx, req); err != nil {
		return nil, err
	}
	req.Header.Set(headerAccept, mediaTypeJSONAPI)
	if method != http.MethodGet && method != http.MethodDelete {
		req.Header.Set(headerContentType, mediaTypeJSONAPI)
	}
	return req, nil
}

func (c *Client) resolveNext(next string) (string, error) {
	if next == "" {
		return "", nil
	}

	ref, err := url.Parse(next)
	if err != nil {
		return "", fmt.Errorf("snyk: parse next link: %w", err)
	}

	var u *url.URL
	if ref.IsAbs() {
		u = ref
	} else {
		u = c.baseURL.ResolveReference(ref)
	}

	u.Scheme = c.baseURL.Scheme
	u.Host = c.baseURL.Host
	return u.String(), nil
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, dest any) error {
	req, err := c.newRequest(ctx, http.MethodGet, path, query)
	if err != nil {
		return err
	}
	return c.doDecode(ctx, req, dest)
}

func (c *Client) doDecode(ctx context.Context, req *http.Request, dest any) error {
	resp, err := c.HTTP.Do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return readErr
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiErrorFromResponse(req.Method, req.URL.String(), resp.StatusCode, string(body))
	}

	if dest == nil {
		return nil
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("snyk: decode response: %w", err)
	}
	return nil
}

func versionQuery(apiVersion string) url.Values {
	q := url.Values{}
	q.Set("version", apiVersion)
	return q
}
