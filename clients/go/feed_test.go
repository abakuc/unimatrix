// SPDX-License-Identifier: MIT
package unimatrix

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
