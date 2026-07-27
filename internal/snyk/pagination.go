package snyk

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

const defaultListLimit = "100"

func (c *Client) collectOrgPages(ctx context.Context, firstPath string, firstQuery url.Values) ([]Org, error) {
	var all []Org
	path := firstPath
	query := cloneValues(firstQuery)

	for {
		var page orgListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return all, nil
		}
	}
}

func (c *Client) collectTargetPages(ctx context.Context, firstPath string, firstQuery url.Values) ([]Target, error) {
	var all []Target
	path := firstPath
	query := cloneValues(firstQuery)

	for {
		var page targetListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return all, nil
		}
	}
}

func (c *Client) collectIntegrationPages(ctx context.Context, firstPath string, firstQuery url.Values) ([]Integration, error) {
	var all []Integration
	path := firstPath
	query := cloneValues(firstQuery)

	for {
		var page integrationListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return all, nil
		}
	}
}

func (c *Client) nextPageRequest(
	baseQuery url.Values,
	next string,
) (path string, query url.Values, done bool, err error) {
	if next == "" {
		return "", nil, true, nil
	}
	resolved, err := c.resolveNext(next)
	if err != nil {
		return "", nil, false, err
	}
	nextURL, err := url.Parse(resolved)
	if err != nil {
		return "", nil, false, fmt.Errorf("snyk: parse next url: %w", err)
	}
	return nextURL.Path, mergeValues(baseQuery, nextURL.Query()), false, nil
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for key, vals := range v {
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[key] = copied
	}
	return out
}

func mergeValues(base, page url.Values) url.Values {
	out := cloneValues(base)
	// Snyk next links repeat filters in a different encoding; only carry cursors forward.
	for _, key := range []string{"starting_after", "ending_before"} {
		if vals, ok := page[key]; ok && len(vals) > 0 {
			out[key] = vals
		} else {
			delete(out, key)
		}
	}
	return out
}

func (c *Client) doNoContent(ctx context.Context, req *http.Request) error {
	resp, err := c.HTTP.Do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return nil
	default:
		return apiErrorFromResponse(req.Method, req.URL.String(), resp.StatusCode, string(body))
	}
}
