package api

import (
	"net/http"
	"sync"
	"time"
)

type rateBucket struct {
	tokens     float64
	lastRefill time.Time
}

// RateLimiter enforces per-IP token-bucket throttling on sensitive unauthenticated endpoints
// such as login and agent enrolment to deter credential stuffing and token brute-forcing.
type RateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*rateBucket
	rate     float64 // tokens per second
	capacity float64
}

// NewRateLimiter constructs a token-bucket limiter allowing burst `capacity` requests
// and refilling at `perMinute / 60` tokens per second.
func NewRateLimiter(perMinute, burst int) *RateLimiter {
	if perMinute <= 0 {
		perMinute = 120
	}
	if burst <= 0 {
		burst = 30
	}
	return &RateLimiter{
		buckets:  make(map[string]*rateBucket),
		rate:     float64(perMinute) / 60.0,
		capacity: float64(burst),
	}
}

// Allow consumes one token for key if available, returning false when throttled.
func (rl *RateLimiter) Allow(key string, now time.Time) bool {
	if rl == nil {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.buckets) > 4096 {
		for k, b := range rl.buckets {
			if now.Sub(b.lastRefill) > 10*time.Minute {
				delete(rl.buckets, k)
			}
		}
	}

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &rateBucket{tokens: rl.capacity - 1, lastRefill: now}
		return true
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rl.rate
		if b.tokens > rl.capacity {
			b.tokens = rl.capacity
		}
		b.lastRefill = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Wrap applies per-IP rate limiting to an http.HandlerFunc.
func (rl *RateLimiter) Wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !rl.Allow(clientIP(r), time.Now().UTC()) {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded; retry shortly")
			return
		}
		next(w, r)
	}
}

// onceIn says yes to the first of the same thing, and no to the rest for ten minutes.
type onceIn struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (o *onceIn) first(what string) bool {
	const quiet, most = 10 * time.Minute, 10_000
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	if at, ok := o.seen[what]; ok && now.Sub(at) < quiet {
		return false
	}
	if o.seen == nil || len(o.seen) >= most {
		kept := map[string]time.Time{}
		for k, at := range o.seen {
			if now.Sub(at) < quiet {
				kept[k] = at
			}
		}
		if len(kept) >= most {
			return false // somebody is trying to fill it
		}
		o.seen = kept
	}
	o.seen[what] = now
	return true
}
