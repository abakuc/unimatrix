package unimatrix

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func registrationQuery(t *testing.T) SignedRegistration {
	t.Helper()
	r, err := SignRegistration(RegistrationRequest{Schema: "unimatrix.registration-request.v1", Registry: "registry:" + strings.Repeat("a", 64), ValidFrom: 10, ValidUntil: 100, Action: RegistrationAction{Operation: "query", ID: RegistrationID("registration:sha256:" + strings.Repeat("a", 64))}}, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func TestRegistrationTransportRefusesRedirectsAndWrongSubjects(t *testing.T) {
	calls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(200) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	client := NewClient(true)
	defer client.Close()
	request := registrationQuery(t)
	if _, err := client.SendRegistration(context.Background(), redirect.URL, request); !errors.Is(err, ErrRedirect) {
		t.Fatalf("redirect: %v", err)
	}
	if calls != 0 {
		t.Fatal("signed private request followed redirect")
	}
	for _, mutation := range []string{"subject", "claims", "extra", "oversize", "status"} {
		t.Run(mutation, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if mutation == "oversize" {
					_, _ = w.Write(bytes.Repeat([]byte{'x'}, MaxRegistration+1))
					return
				}
				v := map[string]any{"schema": "unimatrix.registration-view.v1", "id": "registration:sha256:" + strings.Repeat("a", 64), "submitter": "key", "proposal": RegistrationProposal{}, "predecessor": nil, "successor": nil, "status": "pending", "review_sequence": 0, "reviews": []any{}, "mathematical": "not_evaluated", "publication": "not_performed"}
				switch mutation {
				case "subject":
					v["id"] = "registration:sha256:" + strings.Repeat("b", 64)
				case "claims":
					v["mathematical"] = "passed"
				case "extra":
					v["verified"] = true
				case "status":
					v["status"] = "published"
				}
				_ = json.NewEncoder(w).Encode(v)
			}))
			defer server.Close()
			if _, err := client.SendRegistration(context.Background(), server.URL, request); err == nil {
				t.Fatal("unsafe response accepted")
			}
		})
	}
}
func TestRegistrationSigningHasNoImplicitSubmission(t *testing.T) {
	request := registrationQuery(t)
	copy := request.Bytes()
	copy[0] = 'x'
	if request.Bytes()[0] == 'x' {
		t.Fatal("packet aliases caller bytes")
	}
	client := NewClient(true)
	defer client.Close()
	for _, origin := range []string{"https://example.org/registrations", "https://example.org/?token=secret", "https://user:pass@example.org", "http://example.org"} {
		if _, err := client.SendRegistration(context.Background(), origin, request); !errors.Is(err, ErrTarget) {
			t.Fatalf("origin %s: %v", origin, err)
		}
	}
	for _, id := range []string{"registration:sha256:" + strings.Repeat("A", 64), "umx:1:package:sha256:" + strings.Repeat("a", 64), "../record"} {
		if _, err := ParseRegistrationID(id); err == nil {
			t.Fatal("invalid ID accepted")
		}
	}
	if _, err := SignRegistration(RegistrationRequest{}, nil); err == nil {
		t.Fatal("empty signing request accepted")
	}
}

func TestRegistrationRejectsAmbiguousJSON(t *testing.T) {
	for _, raw := range []string{`{"id":"a","id":"b"}`, `{"nested":{"state":1,"state":2}}`, `{} {}`} {
		if uniqueJSON([]byte(raw)) {
			t.Fatal("ambiguous response accepted")
		}
	}
	if !uniqueJSON([]byte(`{"id":"a","reviews":[]}`)) {
		t.Fatal("valid response refused")
	}
}
