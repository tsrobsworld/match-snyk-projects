package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"time"
)

const (
	defaultMaxRetries = 5
	defaultRetryBase  = time.Second
	defaultRetryMax   = 60 * time.Second
)

// Client performs HTTP requests with optional rate limiting and retries.
type Client struct {
	HTTP       *http.Client
	Limiter    *Limiter
	MaxRetries int
}

// NewClient returns a client with sensible defaults.
func NewClient(limiter *Limiter) *Client {
	return &Client{
		HTTP:       http.DefaultClient,
		Limiter:    limiter,
		MaxRetries: defaultMaxRetries,
	}
}

// Do executes the request, waiting on the limiter and retrying transient failures.
func (c *Client) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("httpx: nil client")
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	maxRetries := c.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.Limiter != nil {
			if err := c.Limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}

		reqClone := req.Clone(ctx)
		resp, err := httpClient.Do(reqClone)
		if err != nil {
			lastErr = err
			if attempt < maxRetries && retryableTransport(err) {
				if waitErr := sleepWithBackoff(ctx, attempt, 0); waitErr != nil {
					return nil, waitErr
				}
				continue
			}
			return nil, err
		}

		if !retryableStatus(resp.StatusCode) || attempt >= maxRetries {
			return resp, nil
		}

		retryAfter := retryAfterDuration(resp)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		if waitErr := sleepWithBackoff(ctx, attempt, retryAfter); waitErr != nil {
			return nil, waitErr
		}
		lastErr = fmt.Errorf("httpx: status %d", resp.StatusCode)
	}

	return nil, lastErr
}

func retryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func retryableTransport(err error) bool {
	return err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func retryAfterDuration(resp *http.Response) time.Duration {
	if resp == nil || resp.Header == nil {
		return 0
	}
	raw := resp.Header.Get("Retry-After")
	if raw == "" {
		return 0
	}
	seconds, err := strconv.Atoi(raw)
	if err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := time.Until(t)
		if d > 0 {
			return d
		}
	}
	return 0
}

func sleepWithBackoff(ctx context.Context, attempt int, retryAfter time.Duration) error {
	delay := retryAfter
	if delay <= 0 {
		delay = defaultRetryBase * time.Duration(1<<attempt)
		if delay > defaultRetryMax {
			delay = defaultRetryMax
		}
		jitter := time.Duration(rand.Int63n(int64(delay / 5)))
		delay += jitter
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
