package snyk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/httpx"
)

const oauthRefreshSkew = 60 * time.Second

type apiToken struct {
	token string
}

func (a *apiToken) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set(headerAuthorization, "token "+a.token)
	return nil
}

type bearerToken struct {
	token string
}

func (b *bearerToken) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set(headerAuthorization, "Bearer "+b.token)
	return nil
}

type oauthClientCredentials struct {
	tokenURL     string
	clientID     string
	clientSecret string
	http         *httpx.Client

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
}

func (o *oauthClientCredentials) Authorize(ctx context.Context, req *http.Request) error {
	token, err := o.accessTokenForRequest(ctx)
	if err != nil {
		return err
	}
	req.Header.Set(headerAuthorization, "Bearer "+token)
	return nil
}

func (o *oauthClientCredentials) accessTokenForRequest(ctx context.Context) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.accessToken != "" && time.Now().Before(o.expiresAt.Add(-oauthRefreshSkew)) {
		return o.accessToken, nil
	}

	body, err := fetchOAuthAccessToken(ctx, o.http, o.tokenURL, o.clientID, o.clientSecret)
	if err != nil {
		return "", err
	}

	access, ok := body["access_token"].(string)
	if !ok || access == "" {
		return "", fmt.Errorf("snyk: oauth response missing access_token")
	}

	expiresIn := 3600.0
	if v, ok := body["expires_in"].(float64); ok && v > 0 {
		expiresIn = v
	}

	o.accessToken = access
	o.expiresAt = time.Now().Add(time.Duration(expiresIn) * time.Second)
	return o.accessToken, nil
}

func fetchOAuthAccessToken(
	ctx context.Context,
	httpClient *httpx.Client,
	tokenURL, clientID, clientSecret string,
) (map[string]any, error) {
	if httpClient == nil {
		httpClient = httpx.NewClient(nil)
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("snyk: oauth token request returned %d: %s", resp.StatusCode, trimBody(string(raw)))
	}

	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("snyk: decode oauth response: %w", err)
	}
	return out, nil
}

func (c *Client) getV1JSON(ctx context.Context, path string, dest any) error {
	u := *c.baseURL
	u.Path = strings.TrimSuffix(c.baseURL.Path, "/") + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if err := c.auth.Authorize(ctx, req); err != nil {
		return err
	}
	req.Header.Set(headerAccept, "*/*")
	return c.doDecode(ctx, req, dest)
}

func (c *Client) postV1NoContent(ctx context.Context, path string) error {
	u := *c.baseURL
	u.Path = strings.TrimSuffix(c.baseURL.Path, "/") + path

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return err
	}
	if err := c.auth.Authorize(ctx, req); err != nil {
		return err
	}
	req.Header.Set(headerAccept, "*/*")
	return c.doNoContent(ctx, req)
}
