// SPDX-License-Identifier: MIT
package unimatrix

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Feed is an origin-bound reader. Use one instance per configured origin.
// The caller must verify capabilities and every returned object independently.
// This transport never writes a cursor, trusts a checkpoint or follows a link.
type Feed struct {
	client *Client
	origin string
	slots  chan struct{}
	retry  bool
}

const feedControlBytes = 256 * 1024

var ErrFeedBusy = errors.New("feed_unavailable_or_rate_limited")

func (c *Client) Feed(origin string) (*Feed, error) {
	if c == nil || c.http == nil {
		return nil, ErrTarget
	}
	u, err := target(origin, c.loopback)
	if err != nil || u.Hostname() == "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return nil, ErrTarget
	}
	return &Feed{client: c, origin: u.Scheme + "://" + u.Host, slots: make(chan struct{}, 4)}, nil
}

// UntrustedControl retains the received bytes without parsing or re-encoding.
type UntrustedControl struct{ raw []byte }

func (u UntrustedControl) Bytes() []byte { return append([]byte(nil), u.raw...) }

func validCheckpoint(s string) bool {
	const p = "umx:1:checkpoint:sha256:"
	if len(s) != len(p)+64 || !strings.HasPrefix(s, p) {
		return false
	}
	for _, b := range s[len(p):] {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

// WithRetries opts in to at most three retries of the same read within
// one 15-second budget. Both handles share the same origin slots.
func (f *Feed) WithRetries() *Feed {
	if f == nil {
		return nil
	}
	copyFeed := *f
	copyFeed.retry = true
	return &copyFeed
}

// Defer ambiguous, date-based and long requests to the operator.
func retryDelay(values []string, attempt uint) time.Duration {
	if attempt >= 3 || len(values) > 1 {
		return 0
	}
	delay := 250 * time.Millisecond << attempt
	if len(values) == 0 {
		return delay
	}
	raw := values[0]
	if raw == "" || strings.Trim(raw, "0123456789") != "" {
		return 0
	}
	seconds, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || seconds > 4 {
		return 0
	}
	return max(delay, time.Duration(seconds)*time.Second)
}

func (f *Feed) get(ctx context.Context, path string) (UntrustedControl, error) {
	var none UntrustedControl
	if ctx == nil || f == nil || f.client == nil || f.slots == nil {
		return none, ErrTarget
	}
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	default:
		return none, ErrFeedBusy
	}
	if !f.retry {
		return f.attempt(ctx, path, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for n := uint(0); ; n++ {
		if ctx.Err() != nil {
			return none, ErrTimeout
		}
		var delay time.Duration
		result, err := f.attempt(ctx, path, func(values []string) { delay = retryDelay(values, n) })
		if delay == 0 {
			return result, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return none, ErrTimeout
		case <-timer.C:
		}
	}
}

func (f *Feed) attempt(ctx context.Context, path string, retry func([]string)) (UntrustedControl, error) {
	var none UntrustedControl
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.origin+path, nil)
	if err != nil {
		return none, ErrTarget
	}
	req.Header.Set("Unimatrix-Feed", "1")
	req.Header.Set("Accept", "application/json")
	res, err := f.client.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return none, ErrTimeout
		}
		return none, ErrTransport
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return none, ErrRedirect
	case res.StatusCode == 404:
		return none, ErrMissing
	case res.StatusCode == 429 || res.StatusCode == 503:
		if retry != nil {
			retry(res.Header.Values("Retry-After"))
		}
		return none, ErrFeedBusy
	case res.StatusCode != 200:
		return none, ErrHTTP
	}
	one := func(name, value string) bool { v := res.Header.Values(name); return len(v) == 1 && v[0] == value }
	if !one("Unimatrix-Feed", "1") || !one("Content-Type", "application/json") || len(res.Header.Values("Content-Encoding")) != 0 || len(res.Header.Values("Content-Range")) != 0 || len(res.Trailer) != 0 {
		return none, ErrRepresentation
	}
	if res.ContentLength > feedControlBytes {
		return none, ErrLimit
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, feedControlBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return none, ErrTimeout
		}
		if retry != nil && errors.Is(err, io.ErrUnexpectedEOF) {
			retry(res.Header.Values("Retry-After"))
		}
		return none, ErrTransport
	}
	if len(b) > feedControlBytes {
		return none, ErrLimit
	}
	if len(b) == 0 || len(res.Trailer) != 0 || (res.ContentLength >= 0 && int64(len(b)) != res.ContentLength) {
		return none, ErrRepresentation
	}
	return UntrustedControl{raw: b}, nil
}
func (f *Feed) Capabilities(ctx context.Context) (UntrustedControl, error) {
	return f.get(ctx, "/capabilities")
}
func (f *Feed) Head(ctx context.Context) (UntrustedControl, error) {
	return f.get(ctx, "/checkpoints/latest")
}
func (f *Feed) Checkpoint(ctx context.Context, size uint64) (UntrustedControl, error) {
	if size > 128 {
		return UntrustedControl{}, ErrLimit
	}
	return f.get(ctx, fmt.Sprintf("/checkpoints/%d", size))
}
func (f *Feed) Entries(ctx context.Context, id string, start, count uint64) (UntrustedControl, error) {
	if !validCheckpoint(id) {
		return UntrustedControl{}, ErrIdentifier
	}
	if count < 1 || count > 16 || start > 128-count {
		return UntrustedControl{}, ErrLimit
	}
	return f.get(ctx, fmt.Sprintf("/entries/%s/%d/%d", id, start, count))
}
func (f *Feed) Consistency(ctx context.Context, old, next string) (UntrustedControl, error) {
	if !validCheckpoint(old) || !validCheckpoint(next) {
		return UntrustedControl{}, ErrIdentifier
	}
	return f.get(ctx, "/proofs/consistency/"+old+"/"+next)
}
func (f *Feed) Inclusion(ctx context.Context, id string, index uint64) (UntrustedControl, error) {
	if !validCheckpoint(id) {
		return UntrustedControl{}, ErrIdentifier
	}
	if index >= 128 {
		return UntrustedControl{}, ErrLimit
	}
	return f.get(ctx, fmt.Sprintf("/proofs/inclusion/%s/%d", id, index))
}
