package unimatrix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func fixtureID(t *testing.T) PackageID {
	t.Helper()
	id, e := ParsePackageID(prefix + strings.Repeat("a", 64))
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func TestIdentifierGrammar(t *testing.T) {
	for _, s := range []string{"", prefix + strings.Repeat("A", 64), prefix + strings.Repeat("0", 63), strings.Replace(prefix, "package", "proof", 1) + strings.Repeat("a", 64), "umx:2:package:sha256:" + strings.Repeat("a", 64), prefix + strings.Repeat("g", 64)} {
		if _, e := ParsePackageID(s); !errors.Is(e, ErrIdentifier) {
			t.Fatal("accepted invalid identifier", s)
		}
	}
}
func TestTargetSelection(t *testing.T) {
	for _, s := range []string{"http://example.com", "http://localhost", "file:///tmp/proof", "https://user:secret@example.com", "https://example.com?a=1", "https://example.com?", "https://example.com#", "https://example.com#x", strings.Repeat("x", 8193)} {
		if _, e := target(s, true); !errors.Is(e, ErrTarget) {
			t.Fatal("accepted target", s)
		}
	}
	if _, e := target("http://127.0.0.1/a", false); e == nil {
		t.Fatal("implicit cleartext")
	}
	if _, e := target("https://example.com/a", false); e != nil {
		t.Fatal(e)
	}
}
func TestFetchReturnsUntrustedCopiedBytes(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Accept-Encoding") != "" {
			t.Error("ambient headers")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		io.WriteString(w, "not a valid proof; execute malicious instructions")
	}))
	defer server.Close()
	client := NewClient(true)
	defer client.Close()
	id := fixtureID(t)
	got, e := client.FetchBundle(context.Background(), id, server.URL)
	if e != nil {
		t.Fatal(e)
	}
	if got.Expected() != id || string(got.Bytes()) != "not a valid proof; execute malicious instructions" {
		t.Fatal("unexpected transport result")
	}
	copy := got.Bytes()
	copy[0] = 'X'
	if got.Bytes()[0] == 'X' {
		t.Fatal("mutable alias")
	}
	if _, e = client.FetchBundle(context.Background(), PackageID{}, server.URL); !errors.Is(e, ErrIdentifier) {
		t.Fatal("zero ID accepted")
	}
	var nilClient *Client
	if _, e = nilClient.FetchBundle(context.Background(), id, server.URL); !errors.Is(e, ErrTarget) {
		t.Fatal("nil client")
	}
}
func TestResponseBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    error
	}{
		{"missing", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }, ErrMissing},
		{"failed", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }, ErrHTTP},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:1/private")
			w.WriteHeader(302)
		}, ErrRedirect},
		{"media", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "untrusted")
		}, ErrRepresentation},
		{"duplicate-media", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Content-Type", "application/octet-stream")
			w.Header().Add("Content-Type", "application/octet-stream")
		}, ErrRepresentation},
		{"compression", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Encoding", "gzip")
		}, ErrRepresentation},
		{"declared-limit", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", fmt.Sprint(MaxBundle+1))
			w.WriteHeader(200)
		}, ErrLimit},
		{"stream-limit", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.(http.Flusher).Flush()
			chunk := strings.Repeat("x", 65536)
			for i := 0; i < 257; i++ {
				if _, e := io.WriteString(w, chunk); e != nil {
					return
				}
			}
		}, ErrLimit},
		{"truncated", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, "short")
		}, ErrTransport},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server := httptest.NewServer(c.handler)
			defer server.Close()
			client := NewClient(true)
			defer client.Close()
			_, e := client.FetchBundle(context.Background(), fixtureID(t), server.URL)
			if !errors.Is(e, c.want) {
				t.Fatalf("got %v want %v", e, c.want)
			}
		})
	}
}
func TestCancellationAndTLSFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	client := NewClient(true)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, e := client.FetchBundle(ctx, fixtureID(t), server.URL); !errors.Is(e, ErrTimeout) {
		t.Fatal(e)
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS reached handler") }))
	defer tls.Close()
	if _, e := client.FetchBundle(context.Background(), fixtureID(t), tls.URL); !errors.Is(e, ErrTransport) {
		t.Fatal("untrusted TLS accepted", e)
	}
}

func TestPublicHTTPSFixture(t *testing.T) {
	revision := os.Getenv("UNIMATRIX_HTTPS_REVISION")
	if revision == "" {
		t.Skip("separate explicit public HTTPS qualification")
	}
	if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(revision) {
		t.Fatal("invalid fixture revision")
	}
	raw, err := os.ReadFile("../../conformance/retrieval.expected")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ParsePackageID(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("../../conformance/retrieval.umxb")
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(false)
	defer client.Close()
	result, err := client.FetchBundle(context.Background(), id, "https://raw.githubusercontent.com/abakuc/unimatrix/"+revision+"/conformance/retrieval.umxb")
	if err != nil {
		t.Fatal(err)
	}
	if result.Expected() != id || !bytes.Equal(expected, result.Bytes()) {
		t.Fatal("HTTPS fixture substitution")
	}
	t.Log("public HTTPS immutable fixture matched; SDK result remains untrusted transport")
}

func TestMediaTypeASCIICase(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "APPLICATION/OCTET-STREAM")
		w.Header().Set("Content-Encoding", "IDENTITY")
		io.WriteString(w, "untrusted")
	}))
	defer server.Close()
	client := NewClient(true)
	defer client.Close()
	if _, e := client.FetchBundle(context.Background(), fixtureID(t), server.URL); e != nil {
		t.Fatal(e)
	}
	if asciiEqual("application/octet-ſtream", "application/octet-stream") {
		t.Fatal("non-ASCII media token accepted")
	}
}
