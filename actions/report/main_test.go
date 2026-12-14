package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestUpdateOwnedCommentPreservesOtherLabels(t *testing.T) {
	calls := []string{}
	c := Client{"test-token", "owner/project", &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Fatal("transport binding")
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		body := "{}"
		switch r.Method + " " + r.URL.Path {
		case "GET /repos/owner/project/issues/14/comments":
			body = `[{"id":1,"body":"<!-- unimatrix-project-report:v1 -->\nspoof","user":{"login":"attacker","type":"User"}},{"id":2,"body":"<!-- unimatrix-project-report:v1 -->\nold","user":{"login":"github-actions[bot]","type":"Bot"}}]`
		case "PATCH /repos/owner/project/issues/comments/2":
		case "GET /repos/owner/project/issues/14/labels":
			body = `[{"name":"bug"},{"name":"unimatrix:failed"}]`
		case "DELETE /repos/owner/project/issues/14/labels/unimatrix:failed":
		case "POST /repos/owner/project/issues/14/labels":
		default:
			t.Fatalf("unexpected write/request %s %s", r.Method, r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	if e := c.publish(14, marker+"\nnew", "passed"); e != nil {
		t.Fatal(e)
	}
	if len(calls) != 5 {
		t.Fatal(calls)
	}
}

func fixture() Run {
	return Run{ID: 42, RunAttempt: 1, Path: ".github/workflows/ci.yml", Event: "pull_request", Status: "completed", Conclusion: "success", HeadSHA: strings.Repeat("a", 40), Repository: Repo{FullName: "owner/project"}}
}
func goodJobs() []Job {
	return []Job{{Name: "test", Conclusion: "success", Steps: []Step{{Name: "Project tests (race, offline)", Conclusion: "success"}, {Name: "Verify reusable convergence knowledge", Conclusion: "success"}}}}
}
func TestRunBinding(t *testing.T) {
	r := fixture()
	if e := validateRun(r, "owner/project", r.Path, 42, 1); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Run){func(r *Run) { r.Repository.FullName = "attacker/project" }, func(r *Run) { r.ID++ }, func(r *Run) { r.RunAttempt++ }, func(r *Run) { r.Status = "in_progress" }, func(r *Run) { r.Path = "other.yml" }, func(r *Run) { r.HeadSHA = "injected" }, func(r *Run) { r.Event = "pull_request_target" }} {
		r := fixture()
		mutate(&r)
		if validateRun(r, "owner/project", ".github/workflows/ci.yml", 42, 1) == nil {
			t.Fatal("accepted unbound run", r)
		}
	}
}
func TestClaimsAndFailureSemantics(t *testing.T) {
	r := fixture()
	body, status := render(r, goodJobs(), "owner/project")
	if status != "passed" || !strings.Contains(body, "Application correctness / refinement | Not evaluated") || !strings.Contains(body, "project-reported") {
		t.Fatal(body)
	}
	for _, jobs := range [][]Job{nil, {{Name: "other", Steps: goodJobs()[0].Steps}}, {{Name: "test", Steps: []Step{{Name: "Project tests (race, offline)", Conclusion: "success"}}}}, append(goodJobs(), goodJobs()...)} {
		s, _, _ := verdict(r, jobs)
		if s == "passed" {
			t.Fatal("false passing report")
		}
	}
	for _, conclusion := range []string{"cancelled", "timed_out", "failure", "skipped"} {
		r := fixture()
		r.Conclusion = conclusion
		s, _, _ := verdict(r, goodJobs())
		if s == "passed" {
			t.Fatal("non-success promoted")
		}
	}
	jobs := goodJobs()
	jobs[0].Steps[1].Conclusion = "failure"
	s, _, proof := verdict(r, jobs)
	if s == "passed" || strings.Contains(proof, "invalid theorem") {
		t.Fatal("failure classification")
	}
}
func TestStalePRDoesNotUpdate(t *testing.T) {
	r := fixture()
	p := PR{Number: 14, State: "open"}
	p.Head.SHA = r.HeadSHA
	p.Base.Repo.FullName = "owner/project"
	if !currentPR(p, r, "owner/project") {
		t.Fatal("current result refused")
	}
	p.Head.SHA = strings.Repeat("b", 40)
	if currentPR(p, r, "owner/project") {
		t.Fatal("stale result")
	}
	p.Head.SHA = r.HeadSHA
	p.State = "closed"
	if currentPR(p, r, "owner/project") {
		t.Fatal("closed PR")
	}
	p.State = "open"
	p.Base.Repo.FullName = "other/repository"
	if currentPR(p, r, "owner/project") {
		t.Fatal("wrong target")
	}
}
