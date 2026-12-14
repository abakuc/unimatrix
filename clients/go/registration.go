// SPDX-License-Identifier: MIT
package unimatrix

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
)

const registrationPayloadType = "application/vnd.unimatrix.registration-request.v1+json"
const MaxRegistration = 64 * 1024

var ErrRegistration = errors.New("invalid_registration_request")

// RegistrationID names a private proposal, not a verified or published package.
type RegistrationID string

func ParseRegistrationID(text string) (RegistrationID, error) {
	const prefix = "registration:sha256:"
	if len(text) != len(prefix)+64 || !strings.HasPrefix(text, prefix) {
		return "", ErrRegistration
	}
	for _, b := range text[len(prefix):] {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return "", ErrRegistration
		}
	}
	return RegistrationID(text), nil
}

type RegistrationProposal struct {
	Kind                 string   `json:"kind"`
	Name                 string   `json:"name"`
	Purpose              string   `json:"purpose"`
	Package              string   `json:"package"`
	ParentPackage        *string  `json:"parent_package"`
	Sources              []string `json:"sources"`
	EvidenceMethods      []string `json:"evidence_methods"`
	Assumptions          string   `json:"assumptions"`
	Reproduction         string   `json:"reproduction"`
	Licence              string   `json:"licence"`
	Attribution          string   `json:"attribution"`
	ProjectReferences    []string `json:"project_references"`
	DisclosureAuthorised bool     `json:"disclosure_authorised"`
}
type RegistrationAction struct {
	Operation        string                `json:"operation"`
	ID               RegistrationID        `json:"id,omitempty"`
	Proposal         *RegistrationProposal `json:"proposal,omitempty"`
	ExpectedSequence *uint64               `json:"expected_sequence,omitempty"`
	Decision         string                `json:"decision,omitempty"`
	Note             string                `json:"note,omitempty"`
}
type RegistrationRequest struct {
	Schema     string             `json:"schema"`
	Registry   string             `json:"registry"`
	ValidFrom  uint64             `json:"valid_from"`
	ValidUntil uint64             `json:"valid_until"`
	Action     RegistrationAction `json:"action"`
}

// SignedRegistration retains the exact request for safe retries. It holds no signing key.
type SignedRegistration struct {
	packet []byte
	route  string
	intent []byte
}

func (s SignedRegistration) Bytes() []byte { return append([]byte(nil), s.packet...) }
func (s SignedRegistration) Route() string { return s.route }

// SignRegistration uses the standard Ed25519 DSSE pre-authentication encoding.
// It neither submits the proposal nor establishes the truth of its claims.
func SignRegistration(request RegistrationRequest, key ed25519.PrivateKey) (SignedRegistration, error) {
	if len(key) != ed25519.PrivateKeySize || request.Schema != "unimatrix.registration-request.v1" || request.ValidUntil <= request.ValidFrom || request.ValidUntil-request.ValidFrom > 600 {
		return SignedRegistration{}, ErrRegistration
	}
	route := "/registrations"
	a := request.Action
	switch a.Operation {
	case "submit":
		if a.Proposal == nil || a.ID != "" || a.ExpectedSequence != nil || a.Decision != "" || a.Note != "" {
			return SignedRegistration{}, ErrRegistration
		}
	case "revise", "query", "review":
		if _, err := ParseRegistrationID(string(a.ID)); err != nil {
			return SignedRegistration{}, err
		}
		suffix := map[string]string{"revise": "revisions", "query": "query", "review": "reviews"}[a.Operation]
		route += "/" + string(a.ID) + "/" + suffix
		if a.Operation == "revise" && (a.Proposal == nil || a.ExpectedSequence != nil || a.Decision != "" || a.Note != "") {
			return SignedRegistration{}, ErrRegistration
		}
		if a.Operation == "query" && (a.Proposal != nil || a.ExpectedSequence != nil || a.Decision != "" || a.Note != "") {
			return SignedRegistration{}, ErrRegistration
		}
		if a.Operation == "review" && (a.Proposal != nil || a.ExpectedSequence == nil || a.Note == "" || !(a.Decision == "needs_changes" || a.Decision == "declined" || a.Decision == "ready_for_catalogue_review")) {
			return SignedRegistration{}, ErrRegistration
		}
	default:
		return SignedRegistration{}, ErrRegistration
	}
	if a.Proposal != nil {
		p := a.Proposal
		if len(p.Sources) > 16 || len(p.ProjectReferences) > 16 || len(p.EvidenceMethods) > 7 {
			return SignedRegistration{}, ErrLimit
		}
		for _, field := range []struct {
			text  string
			limit int
		}{{p.Name, 160}, {p.Purpose, 2048}, {p.Assumptions, 4096}, {p.Reproduction, 4096}, {p.Licence, 1024}, {p.Attribution, 2048}} {
			if len(field.text) > field.limit {
				return SignedRegistration{}, ErrLimit
			}
		}
		for _, reference := range append(append([]string{}, p.Sources...), p.ProjectReferences...) {
			if len(reference) > 2048 {
				return SignedRegistration{}, ErrLimit
			}
		}
		for _, method := range p.EvidenceMethods {
			if len(method) > 32 {
				return SignedRegistration{}, ErrLimit
			}
		}
	}
	if len(request.Registry) > 128 || len(a.Note) > 2048 || len(a.Decision) > 64 {
		return SignedRegistration{}, ErrLimit
	}
	if a.Proposal != nil {
		if _, err := ParsePackageID(a.Proposal.Package); err != nil || !a.Proposal.DisclosureAuthorised {
			return SignedRegistration{}, ErrRegistration
		}
	}
	if a.Proposal != nil {
		p := *a.Proposal
		if p.ProjectReferences == nil {
			p.ProjectReferences = []string{}
		}
		request.Action.Proposal = &p
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return SignedRegistration{}, ErrRegistration
	}
	pae := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(registrationPayloadType), registrationPayloadType, len(payload))), payload...)
	public := key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(public)
	envelope, err := json.Marshal(struct {
		Payload     string              `json:"payload"`
		PayloadType string              `json:"payloadType"`
		Signatures  []map[string]string `json:"signatures"`
	}{base64.StdEncoding.EncodeToString(payload), registrationPayloadType, []map[string]string{{"keyid": "ed25519:sha256:" + hex.EncodeToString(sum[:]), "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, pae))}}})
	if err != nil {
		return SignedRegistration{}, err
	}
	packet, err := json.Marshal(struct {
		Key      string `json:"key"`
		Envelope string `json:"envelope"`
	}{"ed25519:" + hex.EncodeToString(public), string(envelope)})
	if err != nil || len(packet) > MaxRegistration {
		return SignedRegistration{}, ErrLimit
	}
	return SignedRegistration{packet: packet, route: route, intent: append([]byte(nil), payload...)}, nil
}

type RegistrationReview struct {
	Reviewer  string `json:"reviewer"`
	Decision  string `json:"decision"`
	Note      string `json:"note"`
	RequestID string `json:"request_id"`
}

// RegistrationView is a remotely supplied review record, never independent verification.
type RegistrationView struct {
	Schema         string               `json:"schema"`
	ID             RegistrationID       `json:"id"`
	Submitter      string               `json:"submitter"`
	Proposal       RegistrationProposal `json:"proposal"`
	Predecessor    *RegistrationID      `json:"predecessor"`
	Successor      *RegistrationID      `json:"successor"`
	Status         string               `json:"status"`
	ReviewSequence uint64               `json:"review_sequence"`
	Reviews        []RegistrationReview `json:"reviews"`
	Mathematical   string               `json:"mathematical"`
	Publication    string               `json:"publication"`
}

// RegistrationHTTPError contains only a bounded server code, never the proposal or full body.
type RegistrationHTTPError struct {
	Status int
	Code   string
}

func (e *RegistrationHTTPError) Error() string {
	return fmt.Sprintf("registration HTTP %d: %s", e.Status, e.Code)
}
func (c *Client) registrationURL(origin, path string) (*url.URL, error) {
	if c == nil || c.http == nil {
		return nil, ErrTarget
	}
	u, err := target(origin, c.loopback)
	if err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" || u.RawPath != "" {
		return nil, ErrTarget
	}
	u.Path = path
	return u, nil
}

// SendRegistration submits ONLY the explicitly signed request. No automatic retries,
// redirects, GitHub issues or publication. After a timeout the outcome is unknown.
func (c *Client) SendRegistration(ctx context.Context, origin string, signed SignedRegistration) (RegistrationView, error) {
	var out RegistrationView
	if ctx == nil || len(signed.packet) == 0 || len(signed.packet) > MaxRegistration || signed.route == "" {
		return out, ErrRegistration
	}
	u, err := c.registrationURL(origin, signed.route)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(signed.packet))
	if err != nil {
		return out, ErrRegistration
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return out, ErrTransport
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return out, ErrRedirect
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxRegistration+1))
	if err != nil {
		return out, ErrTransport
	}
	if len(body) > MaxRegistration {
		return out, ErrLimit
	}
	if response.StatusCode != http.StatusOK {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &failure)
		if len(failure.Error) > 80 || strings.ContainsAny(failure.Error, "\r\n") {
			failure.Error = "invalid_error_response"
		}
		return out, &RegistrationHTTPError{response.StatusCode, failure.Error}
	}
	if response.Header.Get("Content-Type") != "application/json" {
		return out, ErrRepresentation
	}
	if !uniqueJSON(body) {
		return RegistrationView{}, ErrRepresentation
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&out) != nil || decoder.Decode(new(any)) != io.EOF || out.Schema != "unimatrix.registration-view.v1" || out.Mathematical != "not_evaluated" || out.Publication != "not_performed" || out.ReviewSequence != uint64(len(out.Reviews)) {
		return RegistrationView{}, ErrRepresentation
	}
	if _, err = ParseRegistrationID(string(out.ID)); err != nil {
		return RegistrationView{}, ErrRepresentation
	}
	switch out.Status {
	case "pending", "needs_changes", "declined", "ready_for_catalogue_review", "superseded":
	default:
		return RegistrationView{}, ErrRepresentation
	}
	var intended RegistrationRequest
	if json.Unmarshal(signed.intent, &intended) != nil {
		return RegistrationView{}, ErrRepresentation
	}
	if intended.Action.Operation == "query" || intended.Action.Operation == "review" {
		if out.ID != intended.Action.ID {
			return RegistrationView{}, ErrRepresentation
		}
	} else {
		var envelope struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(signed.packet, &envelope) != nil || out.Submitter != envelope.Key || !reflect.DeepEqual(&out.Proposal, intended.Action.Proposal) {
			return RegistrationView{}, ErrRepresentation
		}
		if intended.Action.Operation == "submit" && out.Predecessor != nil {
			return RegistrationView{}, ErrRepresentation
		}
		if intended.Action.Operation == "revise" && (out.Predecessor == nil || *out.Predecessor != intended.Action.ID) {
			return RegistrationView{}, ErrRepresentation
		}
	}
	return out, nil
}

// FetchRegistrationSchema retrieves the form schema as untrusted presentation metadata.
func (c *Client) FetchRegistrationSchema(ctx context.Context, origin string) (json.RawMessage, error) {
	if ctx == nil {
		return nil, ErrRegistration
	}
	u, err := c.registrationURL(origin, "/registrations/schema")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrRegistration
	}
	response, err := c.http.Do(req)
	if err != nil {
		return nil, ErrTransport
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, ErrRedirect
	}
	if response.StatusCode != 200 {
		return nil, ErrHTTP
	}
	if response.Header.Get("Content-Type") != "application/schema+json" {
		return nil, ErrRepresentation
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxRegistration+1))
	if err != nil {
		return nil, ErrTransport
	}
	if len(data) > MaxRegistration {
		return nil, ErrLimit
	}
	if !json.Valid(data) {
		return nil, ErrRepresentation
	}
	return data, nil
}

// Reject ambiguous duplicate keys before decoding a remotely supplied status record.
func uniqueJSON(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return false
				}
				key, ok := k.(string)
				if !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !value(depth + 1) {
					return false
				}
			}
			close, err := d.Token()
			return err == nil && close == json.Delim('}')
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			close, err := d.Token()
			return err == nil && close == json.Delim(']')
		default:
			return false
		}
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
