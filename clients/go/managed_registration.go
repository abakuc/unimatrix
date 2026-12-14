// SPDX-License-Identifier: MIT
package unimatrix

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// ManagedRegistrationResult is a remotely reported intake record, not independent
// verification. The gateway authenticates an account; it does not sign as the user.
type ManagedRegistrationResult struct {
	Schema       string            `json:"schema"`
	Views        []json.RawMessage `json:"views"`
	Provenance   string            `json:"provenance"`
	Mathematical string            `json:"mathematical"`
	Publication  string            `json:"publication"`
}

// ManagedRegistration calls an explicitly selected account capability gateway.
// Pass nil action to list visible records. The caller supplies a resource token with
// the necessary installed grant/scopes. No ambient token, cookie or retry is used.
func (c *Client) ManagedRegistration(ctx context.Context, origin, token string, action *RegistrationAction) (ManagedRegistrationResult, error) {
	var out ManagedRegistrationResult
	op := "list"
	input := map[string]any{}
	if action != nil {
		a := *action
		op = a.Operation
		switch op {
		case "query":
			op = "get"
			input["id"] = a.ID
		case "submit", "revise":
			if a.Proposal == nil {
				return out, ErrRegistration
			}
			p := *a.Proposal
			if p.ProjectReferences == nil {
				p.ProjectReferences = []string{}
			}
			b, e := json.Marshal(p)
			if e != nil || len(b) > 16384 {
				return out, ErrLimit
			}
			input["proposal_json"] = string(b)
			if op == "revise" {
				input["id"] = a.ID
			}
		case "review":
			if a.ExpectedSequence == nil || *a.ExpectedSequence >= 16 {
				return out, ErrRegistration
			}
			input = map[string]any{"id": a.ID, "expected_sequence": *a.ExpectedSequence, "decision": a.Decision, "note": a.Note}
		default:
			return out, ErrRegistration
		}
		if op == "get" || op == "revise" || op == "review" {
			if _, e := ParseRegistrationID(string(a.ID)); e != nil {
				return out, e
			}
		}
	}
	raw, e := c.managedRegistrationCall(ctx, origin, token, op, input)
	if e != nil {
		return out, e
	}
	if !uniqueJSON(raw) || json.Unmarshal(raw, &out) != nil || out.Schema != "abakuc.proof-registration.v1" || out.Provenance != "managed_identity_gateway" || out.Mathematical != "not_evaluated" || out.Publication != "not_performed" || out.Views == nil {
		return ManagedRegistrationResult{}, ErrRepresentation
	}
	if action != nil {
		if len(out.Views) != 1 {
			return ManagedRegistrationResult{}, ErrRepresentation
		}
		var v struct {
			ID          RegistrationID  `json:"id"`
			Predecessor *RegistrationID `json:"predecessor"`
		}
		if json.Unmarshal(out.Views[0], &v) != nil {
			return ManagedRegistrationResult{}, ErrRepresentation
		}
		if _, e := ParseRegistrationID(string(v.ID)); e != nil {
			return ManagedRegistrationResult{}, ErrRepresentation
		}
		if (op == "get" || op == "review") && v.ID != action.ID {
			return ManagedRegistrationResult{}, ErrRepresentation
		}
		if op == "revise" && (v.Predecessor == nil || *v.Predecessor != action.ID) {
			return ManagedRegistrationResult{}, ErrRepresentation
		}
	}
	return out, nil
}
func (c *Client) ManagedRegistrationSchema(ctx context.Context, origin, token string) (json.RawMessage, error) {
	return c.managedRegistrationCall(ctx, origin, token, "schema", map[string]any{})
}
func (c *Client) managedRegistrationCall(ctx context.Context, origin, token, op string, input map[string]any) (json.RawMessage, error) {
	if ctx == nil || len(token) < 16 || len(token) > 16384 || strings.ContainsAny(token, "\r\n \t") {
		return nil, ErrRegistration
	}
	u, e := c.registrationURL(origin, "/api/capabilities/knowledge_registration."+op+"/invoke")
	if e != nil {
		return nil, e
	}
	body, e := json.Marshal(input)
	if e != nil || len(body) > MaxRegistration {
		return nil, ErrLimit
	}
	req, e := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
	if e != nil {
		return nil, ErrRegistration
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(req)
	if e != nil {
		return nil, ErrTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, ErrRedirect
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 1048577))
	if e != nil {
		return nil, ErrTransport
	}
	if len(data) > 1048576 {
		return nil, ErrLimit
	}
	if resp.StatusCode != 200 {
		return nil, ErrHTTP
	}
	if resp.Header.Get("Content-Type") != "application/json" || !uniqueJSON(data) {
		return nil, ErrRepresentation
	}
	var reply struct {
		Schema string `json:"schema"`
		Result string `json:"result_json"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&reply) != nil || reply.Schema != "abakuc.proof-registration-transport.v1" || !uniqueJSON([]byte(reply.Result)) {
		return nil, ErrRepresentation
	}
	return json.RawMessage(reply.Result), nil
}
