// SPDX-License-Identifier: MIT
package unimatrix

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFeedTransportBounds(t *testing.T) {
	const body = " { \"untrusted\":true }\n"
	id := "umx:1:checkpoint:sha256:" + strings.Repeat("e", 64)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Unimatrix-Feed") != "1" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Unimatrix-Feed", "1")
		switch r.URL.Path {
		case "/entries/" + id + "/112/16":
			_, _ = w.Write([]byte(body))
		case "/checkpoints/0":
			w.Header().Del("Unimatrix-Feed")
			_, _ = w.Write([]byte(body))
		case "/checkpoints/1":
			w.Header().Add("Unimatrix-Feed", "1")
			_, _ = w.Write([]byte(body))
		case "/checkpoints/2":
			w.WriteHeader(206)
		case "/checkpoints/3":
			w.WriteHeader(503)
		case "/checkpoints/4":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte(body))
		case "/checkpoints/5":
			w.Header().Set("Content-Length", "200")
			_, _ = w.Write([]byte(body))
		case "/checkpoints/latest":
			http.Redirect(w, r, "/capabilities", 302)
		case "/capabilities":
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte(strings.Repeat("x", feedControlBytes+1)))
		default:
			t.Error("unexpected route", r.URL.Path)
		}
	}))
	defer srv.Close()
	c := NewClient(true)
	defer c.Close()
	f, err := c.Feed(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = c.Feed(srv.URL + "/foreign"); err != ErrTarget {
		t.Fatal(err)
	}
	if _, err = f.Entries(ctx, id+"/", 0, 1); err != ErrIdentifier {
		t.Fatal(err)
	}
	for _, bounds := range [][2]uint64{{0, 0}, {0, 17}, {127, 2}, {^uint64(0), 1}} {
		if _, err = f.Entries(ctx, id, bounds[0], bounds[1]); err != ErrLimit {
			t.Fatal(bounds, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid requests escaped")
	}
	got, err := f.Entries(ctx, id, 112, 16)
	if err != nil || string(got.Bytes()) != body {
		t.Fatal(got, err)
	}
	for i, want := range []error{ErrRepresentation, ErrRepresentation, ErrHTTP, ErrFeedBusy, ErrRepresentation, ErrTransport} {
		if raw, err := f.Checkpoint(ctx, uint64(i)); err != want || len(raw.Bytes()) != 0 {
			t.Fatal(i, err)
		}
	}
	if _, err = f.Head(ctx); err != ErrRedirect {
		t.Fatal(err)
	}
	if _, err = f.Capabilities(ctx); err != ErrLimit {
		t.Fatal(err)
	}
	if calls.Load() != 9 {
		t.Fatal("unexpected retry or redirect", calls.Load())
	}
}

func TestFeedRetryBudget(t *testing.T) {
	for _, tc := range []struct {
		values  []string
		attempt uint
		want    time.Duration
	}{
		{nil, 0, 250 * time.Millisecond}, {nil, 1, 500 * time.Millisecond}, {nil, 2, time.Second}, {nil, 3, 0},
		{[]string{"2"}, 0, 2 * time.Second}, {[]string{"0"}, 1, 500 * time.Millisecond},
		{[]string{"1", "1"}, 0, 0}, {[]string{"5"}, 0, 0}, {[]string{"+1"}, 0, 0}, {[]string{"Wed, 21 Oct 2015 07:28:00 GMT"}, 0, 0},
	} {
		if got := retryDelay(tc.values, tc.attempt); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	var calls atomic.Int32
	waiting := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch r.URL.Path {
		case "/checkpoints/latest":
			if n == 1 {
				w.WriteHeader(429)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Unimatrix-Feed", "1")
			if n == 2 {
				w.Header().Set("Content-Length", "10")
			}
			_, _ = w.Write([]byte(" {} "))
		case "/checkpoints/0":
			w.WriteHeader(503)
		case "/checkpoints/1":
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(503)
		case "/checkpoints/2":
			w.WriteHeader(500)
		case "/checkpoints/3":
			w.Header().Set("Retry-After", "4")
			w.WriteHeader(429)
			waiting <- struct{}{}
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	c := NewClient(true)
	defer c.Close()
	single, err := c.Feed(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f := single.WithRetries()
	ctx := context.Background()
	if raw, err := f.Head(ctx); err != nil || string(raw.Bytes()) != " {} " || calls.Load() != 3 {
		t.Fatal(err, calls.Load())
	}
	for _, tc := range []struct {
		feed  *Feed
		size  uint64
		want  error
		count int32
	}{
		{single, 0, ErrFeedBusy, 1}, {f, 0, ErrFeedBusy, 4}, {f, 1, ErrFeedBusy, 1}, {f, 2, ErrHTTP, 1},
	} {
		calls.Store(0)
		if raw, err := tc.feed.Checkpoint(ctx, tc.size); err != tc.want || len(raw.Bytes()) != 0 || calls.Load() != tc.count {
			t.Fatal(tc, err, calls.Load())
		}
	}
	calls.Store(0)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	go func() {
		select {
		case <-waiting:
			cancel()
		case <-bounded.Done():
		}
	}()
	if _, err := f.Checkpoint(bounded, 3); err != ErrTimeout || calls.Load() != 1 {
		t.Fatal(err, calls.Load())
	}
}
