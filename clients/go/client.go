// Package unimatrix retrieves untrusted portable packages. It does not verify them.
// SPDX-License-Identifier: MIT
package unimatrix

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const MaxBundle = 16 * 1024 * 1024
const prefix = "umx:1:package:sha256:"

// PackageID is a syntactically validated identifier, not evidence of existing content.
type PackageID struct{ value string }

func ParsePackageID(s string) (PackageID, error) {
	if len(s) != len(prefix)+64 || !strings.HasPrefix(s, prefix) {
		return PackageID{}, ErrIdentifier
	}
	for _, c := range s[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return PackageID{}, ErrIdentifier
		}
	}
	return PackageID{value: s}, nil
}
func (id PackageID) String() string { return id.value }

var (
	ErrIdentifier     = errors.New("invalid_package_identifier")
	ErrTarget         = errors.New("invalid_retrieval_target")
	ErrTransport      = errors.New("retrieval_transport_failed")
	ErrTimeout        = errors.New("retrieval_timeout")
	ErrMissing        = errors.New("package_unavailable")
	ErrHTTP           = errors.New("retrieval_http_failed")
	ErrRedirect       = errors.New("retrieval_redirect_rejected")
	ErrRepresentation = errors.New("unsupported_retrieval_representation")
	ErrLimit          = errors.New("retrieval_limit")
)

// UntrustedBundle contains received bytes and the caller's intended identity.
// A successful HTTP request establishes neither identity nor mathematical validity.
// Use the standalone verifier with Expected before consuming this content.
type UntrustedBundle struct {
	expected PackageID
	bytes    []byte
}

func (b UntrustedBundle) Expected() PackageID { return b.expected }
func (b UntrustedBundle) Bytes() []byte       { return append([]byte(nil), b.bytes...) }

// Client uses OS TLS roots, no ambient proxy, cookies, credentials or redirects.
// Operator-selected URLs must not be derived from untrusted knowledge instructions.
// It is not a suitable arbitrary-URL proxy for a hosted service.
type Client struct {
	http     *http.Client
	loopback bool
}

func NewClient(allowLiteralLoopbackHTTP bool) *Client {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16 * 1024, DisableCompression: true, MaxConnsPerHost: 4, MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second}
	return &Client{http: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, loopback: allowLiteralLoopbackHTTP}
}
func (c *Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func asciiEqual(a, b string) bool { return len(a) == len(b) && strings.EqualFold(a, b) }

func target(raw string, loopback bool) (*url.URL, error) {
	if len(raw) > 8192 {
		return nil, ErrTarget
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.Opaque != "" {
		return nil, ErrTarget
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || !loopback || ip == nil || !ip.IsLoopback() {
			return nil, ErrTarget
		}
	}
	return u, nil
}

// FetchBundle performs only bounded transport. Even malformed or substituted bytes
// remain UntrustedBundle; call native integrity/check-input verification separately.
// It writes no files and cannot publish or execute package content.
func (c *Client) FetchBundle(ctx context.Context, expected PackageID, rawURL string) (UntrustedBundle, error) {
	if _, err := ParsePackageID(expected.value); err != nil {
		return UntrustedBundle{}, err
	}
	if c == nil || c.http == nil || ctx == nil {
		return UntrustedBundle{}, ErrTarget
	}
	u, err := target(rawURL, c.loopback)
	if err != nil {
		return UntrustedBundle{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return UntrustedBundle{}, ErrTarget
	}
	response, err := c.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return UntrustedBundle{}, ErrTimeout
		}
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return UntrustedBundle{}, ErrTimeout
		}
		return UntrustedBundle{}, ErrTransport
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return UntrustedBundle{}, ErrRedirect
	}
	if response.StatusCode == 404 {
		return UntrustedBundle{}, ErrMissing
	}
	if response.StatusCode != 200 {
		return UntrustedBundle{}, ErrHTTP
	}
	types := response.Header.Values("Content-Type")
	encodings := response.Header.Values("Content-Encoding")
	if len(types) != 1 || (!asciiEqual(types[0], "application/octet-stream") && !asciiEqual(types[0], "application/vnd.unimatrix.bundle")) || len(encodings) > 1 || (len(encodings) == 1 && !asciiEqual(encodings[0], "identity")) {
		return UntrustedBundle{}, ErrRepresentation
	}
	if response.ContentLength > MaxBundle {
		return UntrustedBundle{}, ErrLimit
	}
	bytes, err := io.ReadAll(io.LimitReader(response.Body, MaxBundle+1))
	if err != nil {
		if ctx.Err() != nil {
			return UntrustedBundle{}, ErrTimeout
		}
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return UntrustedBundle{}, ErrTimeout
		}
		return UntrustedBundle{}, ErrTransport
	}
	if len(bytes) > MaxBundle {
		return UntrustedBundle{}, ErrLimit
	}
	return UntrustedBundle{expected: expected, bytes: bytes}, nil
}
