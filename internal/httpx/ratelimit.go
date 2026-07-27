package httpx

import (
	"context"
	"time"

	"golang.org/x/time/rate"
)

// Limiter wraps a token bucket for outbound API calls.
type Limiter struct {
	lim *rate.Limiter
}

// NewLimiter creates a limiter averaging requestsPerMinute with the given burst.
func NewLimiter(requestsPerMinute int, burst int) *Limiter {
	if requestsPerMinute < 1 {
		requestsPerMinute = 60
	}
	if burst < 1 {
		burst = 1
	}
	interval := time.Minute / time.Duration(requestsPerMinute)
	return &Limiter{lim: rate.NewLimiter(rate.Every(interval), burst)}
}

// Wait blocks until a request token is available or ctx is canceled.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil || l.lim == nil {
		return nil
	}
	return l.lim.Wait(ctx)
}
