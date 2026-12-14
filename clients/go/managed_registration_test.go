package unimatrix

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagedRegistrationExplicitAuthorityAndScope(t *testing.T) {
	token := strings.Repeat("t", 32)
	overclaim := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/capabilities/knowledge_registration.list/invoke" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("incorrect capability or token")
		}
		value := map[string]any{"schema": "abakuc.proof-registration.v1", "views": []any{}, "provenance": "managed_identity_gateway", "mathematical": "not_evaluated", "publication": "not_performed"}
		if overclaim {
			value["mathematical"] = "passed"
		}
		b, _ := json.Marshal(value)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"schema": "abakuc.proof-registration-transport.v1", "result_json": string(b)})
	}))
	defer server.Close()
	c := NewClient(true)
	defer c.Close()
	if _, e := c.ManagedRegistration(context.Background(), server.URL, token, nil); e != nil {
		t.Fatal(e)
	}
	overclaim = true
	if _, e := c.ManagedRegistration(context.Background(), server.URL, token, nil); e == nil {
		t.Fatal("overclaim accepted")
	}
	if _, e := c.ManagedRegistration(context.Background(), server.URL, "", nil); e == nil {
		t.Fatal("ambient authority accepted")
	}
	if _, e := c.ManagedRegistration(context.Background(), server.URL, token, &RegistrationAction{Operation: "publish"}); e == nil {
		t.Fatal("unsupported publication accepted")
	}
}
