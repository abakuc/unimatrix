// Same-operator, loopback-only qualification. Synthetic keys never leave this rig.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	umx "github.com/abakuc/unimatrix/clients/go"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
func file(path string, value any) {
	data, err := json.Marshal(value)
	must(err)
	must(os.WriteFile(path, data, 0600))
}
func run(bin string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("%s: %v %s", args[0], err, out))
	}
	return out
}
func key(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)) }
func public(k ed25519.PrivateKey) string {
	return "ed25519:" + hex.EncodeToString(k.Public().(ed25519.PublicKey))
}

type server struct {
	cmd *exec.Cmd
	url string
}

func start(bin, store string) server {
	cmd := exec.Command(bin, "serve", store, "--listen", "127.0.0.1:0", "--connection-seconds", "3")
	out, err := cmd.StdoutPipe()
	must(err)
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	ch := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		if scanner.Scan() {
			ch <- scanner.Text()
		}
		for scanner.Scan() {
		}
	}()
	select {
	case line := <-ch:
		var v struct {
			Address string `json:"address"`
		}
		must(json.Unmarshal([]byte(line), &v))
		require(strings.HasPrefix(v.Address, "127.0.0.1:"), "unexpected listen address")
		return server{cmd, "http://" + v.Address}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		panic("server startup timeout")
	}
}
func stop(s server) { _ = s.cmd.Process.Kill(); _ = s.cmd.Wait() }
func main() {
	root := os.Getenv("UNIMATRIX_ROOT")
	require(root != "", "explicit root required")
	bin := filepath.Join(root, "target/release/unimatrix-registry")
	cli := filepath.Join(root, "target/release/unimatrix")
	tmp, err := os.MkdirTemp("", "unimatrix-registration-")
	must(err)
	defer os.RemoveAll(tmp)
	owner, other, reviewer := key(41), key(42), key(43)
	registry := "registry:" + strings.Repeat("a", 64)
	pubPolicy := filepath.Join(tmp, "publication-policy.json")
	file(pubPolicy, map[string]any{"schema": "unimatrix.publication-policy.v1", "registry": registry, "valid_from": 1, "valid_until": 4102444800, "licences": []string{"MIT"}, "publishers": []any{map[string]any{"key": public(owner), "state": map[string]string{"status": "active"}, "valid_from": 1, "valid_until": 4102444800}}})
	store := filepath.Join(tmp, "store")
	run(bin, "init", store, "--policy", pubPolicy, "--quota-bytes", "134217728", "--max-packages", "10")
	s := start(bin, store)
	defer func() {
		if s.cmd != nil {
			stop(s)
		}
	}()
	client := umx.NewClient(true)
	defer client.Close()
	ctx := context.Background()
	cases := []string{}
	check := func(name string) { cases = append(cases, name) }
	policyPath := filepath.Join(tmp, "registration-policy.json")
	submitters := []string{public(owner), public(other)}
	sort.Strings(submitters)
	policy := map[string]any{"schema": "unimatrix.registration-policy.v1", "registry": registry, "valid_from": 1, "valid_until": 4102444800, "submitters": submitters, "reviewers": []string{public(reviewer)}}
	request := func(action umx.RegistrationAction, k ed25519.PrivateKey) umx.SignedRegistration {
		now := uint64(time.Now().Unix())
		signed, err := umx.SignRegistration(umx.RegistrationRequest{Schema: "unimatrix.registration-request.v1", Registry: registry, ValidFrom: now - 1, ValidUntil: now + 300, Action: action}, k)
		must(err)
		return signed
	}
	send := func(req umx.SignedRegistration) umx.RegistrationView {
		view, err := client.SendRegistration(ctx, s.url, req)
		must(err)
		return view
	}
	refused := func(req umx.SignedRegistration, status int) {
		_, err := client.SendRegistration(ctx, s.url, req)
		var e *umx.RegistrationHTTPError
		require(errors.As(err, &e) && e.Status == status, fmt.Sprintf("expected HTTP %d, got %v", status, err))
	}
	bundle := filepath.Join(root, "conformance/retrieval.umxb")
	idBytes, err := os.ReadFile(filepath.Join(root, "conformance/retrieval.expected"))
	must(err)
	packageID := strings.TrimSpace(string(idBytes))
	scope := "synthetic package fixture; not a mathematical proof"
	if os.Getenv("REGISTRATION_DOGFOOD") == "1" {
		bundle = filepath.Join(root, "convergence-release/convergence.bundle")
		var inventory struct {
			Package string `json:"package"`
		}
		data, err := os.ReadFile(filepath.Join(root, "convergence-release/inventory.json"))
		must(err)
		must(json.Unmarshal(data, &inventory))
		packageID = inventory.Package
		var proof struct {
			Package          string `json:"package"`
			Mathematical     string `json:"mathematical"`
			NativeExecutions int    `json:"native_executions"`
		}
		data, err = os.ReadFile(filepath.Join(root, "research-evidence/convergence/result.json"))
		must(err)
		must(json.Unmarshal(data, &proof))
		require(proof.Package == packageID && proof.Mathematical == "passed" && proof.NativeExecutions == 2, "fresh convergence qualification missing")
		scope = "freshly packaged snapshot convergence proof, two upstream native replays; registration itself does not verify mathematics"
	}
	var integrity struct {
		Results struct {
			Integrity    string `json:"integrity"`
			Mathematical string `json:"mathematical"`
		} `json:"results"`
	}
	must(json.Unmarshal(run(cli, "verify", "--offline", bundle, "--expect", packageID), &integrity))
	require(integrity.Results.Integrity == "passed" && integrity.Results.Mathematical == "not_evaluated", "integrity scope conflated")
	check("offline-package-integrity")
	proposal := umx.RegistrationProposal{Kind: "new_proof", Name: "Unimatrix registration dogfood", Purpose: scope, Package: packageID, Sources: []string{"https://github.com/abakuc/unimatrix/tree/" + os.Getenv("GITHUB_SHA") + "/knowledge/snapshot-convergence"}, EvidenceMethods: []string{"integrity"}, Assumptions: "Self-reported generic model evidence; no application refinement or independent operators.", Reproduction: "Use the pinned native CLI and retained bundle. Registration checks do not execute proofs.", Licence: "MIT", Attribution: "Synthetic intake fixture; preserve the source package attribution before any real publication.", ProjectReferences: []string{}, DisclosureAuthorised: true}
	if os.Getenv("REGISTRATION_DOGFOOD") == "1" {
		proposal.Licence = "MIT AND Apache-2.0"
		proposal.Attribution = "Abakuc; Lean contributors. See retained LICENSE and LEAN-LICENSE."
		proposal.EvidenceMethods = []string{"integrity", "mathematical"}
	}
	submit := request(umx.RegistrationAction{Operation: "submit", Proposal: &proposal}, owner)
	refused(submit, 503)
	check("disabled-until-policy-activation")
	file(policyPath, policy)
	run(bin, "registration-policy", "activate", store, "--policy", policyPath)
	schema, err := client.FetchRegistrationSchema(ctx, s.url)
	must(err)
	require(bytes.Contains(schema, []byte("registration-proposal:v1")), "schema unavailable")
	check("schema-for-website-and-sdk")
	first := send(submit)
	require(first.Status == "pending" && first.Publication == "not_performed" && first.Mathematical == "not_evaluated", "submission overclaims")
	check("signed-go-to-rust-submission")
	require(send(submit).ID == first.ID, "retry changed identity")
	check("idempotent-submit")
	refused(request(umx.RegistrationAction{Operation: "query", ID: first.ID}, other), 403)
	check("unrelated-submitter-cannot-read")
	require(send(request(umx.RegistrationAction{Operation: "query", ID: first.ID}, owner)).ID == first.ID, "owner read failed")
	require(send(request(umx.RegistrationAction{Operation: "query", ID: first.ID}, reviewer)).ID == first.ID, "reviewer read failed")
	sequence := uint64(0)
	reviewAction := umx.RegistrationAction{Operation: "review", ID: first.ID, ExpectedSequence: &sequence, Decision: "ready_for_catalogue_review", Note: "References inspected in a synthetic test; not publication approval."}
	refused(request(reviewAction, owner), 403)
	check("submitter-cannot-review")
	review := request(reviewAction, reviewer)
	require(send(review).ReviewSequence == 1, "review sequence")
	require(send(review).ReviewSequence == 1, "review retry duplicated")
	changedReview := reviewAction
	changedReview.Decision = "declined"
	refused(request(changedReview, reviewer), 409)
	check("stale-review-cannot-overwrite")
	changed := proposal
	changed.Purpose += " Corrected limits."
	revision := request(umx.RegistrationAction{Operation: "revise", ID: first.ID, Proposal: &changed}, owner)
	second := send(revision)
	require(second.ID != first.ID && second.Status == "pending" && second.ReviewSequence == 0 && second.Predecessor != nil && *second.Predecessor == first.ID, "correction inherited review")
	require(send(revision).ID == second.ID, "revision retry changed id")
	check("immutable-correction-resets-review")
	old := send(request(umx.RegistrationAction{Operation: "query", ID: first.ID}, owner))
	require(old.Status == "superseded" && old.Proposal.Purpose == proposal.Purpose, "parent changed")
	sequence = 1
	refused(request(reviewAction, reviewer), 409)
	check("superseded-review-refused")
	sequence = 0
	concurrent := umx.RegistrationAction{Operation: "review", ID: second.ID, ExpectedSequence: &sequence, Decision: "needs_changes", Note: "Concurrent decision A"}
	a := request(concurrent, reviewer)
	concurrent.Note = "Concurrent decision B"
	b := request(concurrent, reviewer)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, r := range []umx.SignedRegistration{a, b} {
		wg.Add(1)
		go func(r umx.SignedRegistration) {
			defer wg.Done()
			_, err := client.SendRegistration(ctx, s.url, r)
			results <- err
		}(r)
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			var e *umx.RegistrationHTTPError
			require(errors.As(err, &e) && (e.Status == 409 || e.Status == 503), "unexpected concurrency error")
		}
	}
	require(success == 1, "competing reviews both accepted")
	check("concurrent-reviews-serialised")
	stop(s)
	s = start(bin, store)
	require(send(request(umx.RegistrationAction{Operation: "query", ID: second.ID}, owner)).ReviewSequence == 1, "restart lost review")
	check("durable-restart")
	publicResponse, err := http.Get(s.url + "/discovery")
	must(err)
	data, err := io.ReadAll(publicResponse.Body)
	must(err)
	publicResponse.Body.Close()
	require(!bytes.Contains(data, []byte("registration:sha256:")) && !bytes.Contains(data, []byte(proposal.Name)), "private submission in discovery")
	check("private-intake-not-discovered")
	raw := func(path string, body []byte, status int) {
		r, err := http.Post(s.url+path, "application/json", bytes.NewReader(body))
		must(err)
		defer r.Body.Close()
		require(r.StatusCode == status, fmt.Sprintf("raw expected %d got %d", status, r.StatusCode))
		require(r.Header.Get("Cache-Control") == "no-store", "private error cacheable")
	}
	raw("/registrations", []byte(`{"key":"x","key":"y","envelope":""}`), 400)
	raw("/registrations", bytes.Repeat([]byte("x"), umx.MaxRegistration+1), 413)
	check("duplicate-and-oversized-input-refused")
	raw("/registrations/"+string(first.ID)+"/query", submit.Bytes(), 403)
	check("signed-operation-bound-to-route")
	r, err := http.Post(s.url+"/packages", "application/json", bytes.NewReader(submit.Bytes()))
	must(err)
	r.Body.Close()
	require(r.StatusCode != 200 && r.StatusCode != 201, "registration authorised publication")
	check("registration-is-not-publication-authority")
	policy["submitters"] = []string{public(other)}
	file(policyPath, policy)
	run(bin, "registration-policy", "activate", store, "--policy", policyPath)
	refused(submit, 403)
	refused(request(umx.RegistrationAction{Operation: "query", ID: first.ID}, owner), 403)
	check("revocation-applies-to-retries-and-reads")
	inputDigests := map[string]string{}
	for _, name := range []string{"crates/attestation/src/registration.rs", "clients/go/registration.go", "schemas/registration-proposal.json", "specs/allium/registration-admission.allium", "specs/allium/registration-review.allium", "specs/allium/registration-visibility.allium"} {
		data, err := os.ReadFile(filepath.Join(root, name))
		must(err)
		sum := sha256.Sum256(data)
		inputDigests[name] = hex.EncodeToString(sum[:])
	}
	report := map[string]any{"source": os.Getenv("GITHUB_SHA"), "package": packageID, "registration": first.ID, "successor": second.ID, "cases": cases, "inputs_sha256": inputDigests, "scope": scope, "network": "loopback-only namespace", "independent_operators": 0, "publication": "not_performed"}
	output := filepath.Join(root, "evidence/registration.json")
	if os.Getenv("REGISTRATION_DOGFOOD") == "1" {
		output = filepath.Join(root, "research-evidence/registration-dogfood.json")
	}
	file(output, report)
	encoded, err := json.Marshal(report)
	must(err)
	fmt.Println("UNIMATRIX_REGISTRATION " + string(encoded))
}
