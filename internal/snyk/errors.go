package snyk

import (
	"errors"
	"fmt"
)

// ErrNotFound indicates the requested resource does not exist.
var ErrNotFound = errors.New("snyk: not found")

// APIError is returned for non-success Snyk HTTP responses.
type APIError struct {
	StatusCode int
	Method     string
	URL        string
	Body       string
}

func (e *APIError) Error() string {
	if e == nil {
		return "snyk: api error"
	}
	msg := fmt.Sprintf("snyk: %s %s returned %d", e.Method, e.URL, e.StatusCode)
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

func apiErrorFromResponse(method, url string, status int, body string) error {
	switch status {
	case 404:
		return ErrNotFound
	default:
		return &APIError{
			StatusCode: status,
			Method:     method,
			URL:        url,
			Body:       trimBody(body),
		}
	}
}

func trimBody(body string) string {
	const maxLen = 512
	if len(body) <= maxLen {
		return body
	}
	return body[:maxLen] + "..."
}

// IsNotFound reports whether err is ErrNotFound.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}
