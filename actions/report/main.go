// MIT. Presentation of GitHub CI observations, not a mathematical acceptance policy.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const marker = "<!-- unimatrix-project-report:v1 -->"

var slug = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var sha = regexp.MustCompile(`^[a-f0-9]{40}$`)

type Repo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}
type PR struct {
	Number int
	State  string
	Head   struct {
		SHA  string
		Repo Repo
	}
	Base struct{ Repo Repo }
}
type Run struct {
	ID                              int64
	RunAttempt                      int `json:"run_attempt"`
	Path, Event, Status, Conclusion string
	HeadSHA                         string `json:"head_sha"`
	HeadBranch                      string `json:"head_branch"`
	Repository                      Repo
	PullRequests                    []PR `json:"pull_requests"`
}
type Step struct{ Name, Conclusion string }
type Job struct {
	Name, Conclusion string
	Steps            []Step
}
type Client struct {
	token, repo string
	http        *http.Client
}

func (c Client) api(method, path string, body, out any) error {
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequest(method, "https://api.github.com/repos/"+c.repo+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("GitHub %s %s: status %d", method, path, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 2*1024*1024+1))
	if err != nil {
		return err
	}
	if len(b) > 2*1024*1024 {
		return fmt.Errorf("GitHub response exceeds bound")
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}
func validateRun(r Run, repo, path string, id int64, attempt int) error {
	if !slug.MatchString(repo) || r.Repository.FullName != repo || r.ID != id || r.RunAttempt != attempt || r.Status != "completed" || r.Path != path || !sha.MatchString(r.HeadSHA) || (r.Event != "pull_request" && r.Event != "push" && r.Event != "workflow_dispatch") {
		return fmt.Errorf("run binding refused")
	}
	return nil
}
func currentPR(p PR, r Run, repo string) bool {
	return p.Number > 0 && p.State == "open" && p.Head.SHA == r.HeadSHA && p.Base.Repo.FullName == repo
}
func verdict(r Run, jobs []Job) (string, string, string) {
	tests, proof := "not evaluated", "not evaluated"
	matches := 0
	for _, j := range jobs {
		if j.Name != "test" {
			continue
		}
		matches++
		for _, s := range j.Steps {
			switch s.Name {
			case "Project tests (race, offline)":
				if s.Conclusion == "success" {
					tests = "passed (project-reported)"
				} else {
					tests = "not passed; inspect run"
				}
			case "Verify reusable convergence knowledge":
				if s.Conclusion == "success" {
					proof = "passed (project-reported replay)"
				} else {
					proof = "not established; inspect run"
				}
			}
		}
	}
	status := "inconclusive"
	if r.Conclusion == "failure" {
		status = "failed"
	}
	if r.Conclusion == "success" && matches == 1 && tests == "passed (project-reported)" && proof == "passed (project-reported replay)" {
		status = "passed"
	}
	return status, tests, proof
}
func render(r Run, jobs []Job, repo string) (string, string) {
	status, tests, proof := verdict(r, jobs)
	url := fmt.Sprintf("https://github.com/%s/actions/runs/%d/attempts/%d", repo, r.ID, r.RunAttempt)
	body := fmt.Sprintf("%s\n### Unimatrix — configured checks %s\n\nTrigger head: `%s` · [Run and evidence](%s)\n\n| Dimension | Observation |\n| --- | --- |\n| Application tests | %s |\n| Reusable proof | %s |\n| Specification mapping | Not evaluated |\n| Application correctness / refinement | Not evaluated |\n\nThis is a project-reported CI summary, not independent operator verification. PR checks may execute a synthetic merge commit; the exact checked-out commit is recorded in the producer summary and bound subject. A failed CI run does not establish that a theorem is false. Exact proof identities, test-event counts, assumptions and original reports are in the run summary and artifacts. Artifacts are retained for 30 days; the run is the authoritative history. Raw JSONL contains test events, not one test per line. Labels display status and grant no approval.\n", marker, status, r.HeadSHA, url, tests, proof)
	return body, status
}
func (c Client) publish(number int, body, status string) error {
	prefix := fmt.Sprintf("/issues/%d", number)
	type Comment struct {
		ID   int64
		Body string
		User struct{ Login, Type string }
	}
	var found int64
	// Bounded pagination; fail rather than create duplicate comments beyond the bound.
	for page := 1; page <= 20; page++ {
		var comments []Comment
		if e := c.api("GET", fmt.Sprintf("%s/comments?per_page=100&page=%d", prefix, page), nil, &comments); e != nil {
			return e
		}
		for _, v := range comments {
			if v.User.Login == "github-actions[bot]" && v.User.Type == "Bot" && strings.HasPrefix(v.Body, marker+"\n") {
				found = v.ID
			}
		}
		if len(comments) < 100 {
			break
		}
		if page == 20 {
			return fmt.Errorf("comment scan limit")
		}
	}
	path, method := prefix+"/comments", "POST"
	if found != 0 {
		path, method = fmt.Sprintf("/issues/comments/%d", found), "PATCH"
	}
	if e := c.api(method, path, map[string]string{"body": body}, nil); e != nil {
		return e
	}
	labels := []string{"unimatrix:passed", "unimatrix:failed", "unimatrix:inconclusive"}
	var existing []struct{ Name string }
	if e := c.api("GET", prefix+"/labels?per_page=100", nil, &existing); e != nil {
		return e
	}
	for _, l := range existing {
		for _, own := range labels {
			if l.Name == own && l.Name != "unimatrix:"+status {
				if e := c.api("DELETE", prefix+"/labels/"+l.Name, nil, nil); e != nil {
					return e
				}
			}
		}
	}
	return c.api("POST", prefix+"/labels", map[string]any{"labels": []string{"unimatrix:" + status}}, nil)
}
func execute() error {
	if os.Getenv("GITHUB_EVENT_NAME") != "workflow_run" {
		return fmt.Errorf("trusted workflow_run required")
	}
	b, e := os.ReadFile(os.Getenv("GITHUB_EVENT_PATH"))
	if e != nil {
		return e
	}
	var event struct {
		Action      string
		WorkflowRun Run `json:"workflow_run"`
	}
	if e = json.Unmarshal(b, &event); e != nil {
		return e
	}
	if event.Action != "completed" {
		return fmt.Errorf("completed event required")
	}
	repo := os.Getenv("GITHUB_REPOSITORY")
	if !slug.MatchString(repo) {
		return fmt.Errorf("repository")
	}
	c := Client{os.Getenv("UMX_REPORT_TOKEN"), repo, &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirect refused") }}}
	r := Run{}
	if e = c.api("GET", fmt.Sprintf("/actions/runs/%d", event.WorkflowRun.ID), nil, &r); e != nil {
		return e
	}
	if e = validateRun(r, repo, os.Getenv("UMX_REPORT_WORKFLOW"), event.WorkflowRun.ID, event.WorkflowRun.RunAttempt); e != nil {
		return e
	}
	// Only latest attempt can update a mutable projection; original runs remain retained.
	var jobs struct {
		Total int `json:"total_count"`
		Jobs  []Job
	}
	if e = c.api("GET", fmt.Sprintf("/actions/runs/%d/attempts/%d/jobs?per_page=100", r.ID, r.RunAttempt), nil, &jobs); e != nil {
		return e
	}
	if jobs.Total > 100 {
		return fmt.Errorf("job limit")
	}
	body, status := render(r, jobs.Jobs, repo)
	var targets []int
	if r.Event == "pull_request" {
		for _, candidate := range r.PullRequests {
			var p PR
			if e = c.api("GET", fmt.Sprintf("/pulls/%d", candidate.Number), nil, &p); e != nil {
				return e
			}
			if currentPR(p, r, repo) {
				targets = append(targets, p.Number)
			}
		}
	} else {
		var repository Repo
		if e = c.api("GET", "", nil, &repository); e != nil {
			return e
		}
		if r.HeadBranch != repository.DefaultBranch {
			return fmt.Errorf("only default-branch non-PR reports allowed")
		}
		var head struct{ SHA string }
		if e = c.api("GET", "/commits/"+repository.DefaultBranch, nil, &head); e != nil {
			return e
		}
		if head.SHA != r.HeadSHA {
			fmt.Println("Superseded default-branch result; no report update")
			return nil
		}
		if issue := os.Getenv("UMX_REPORT_ISSUE"); issue != "" {
			n, e := strconv.Atoi(issue)
			if e != nil || n < 1 {
				return fmt.Errorf("tracking issue")
			}
			targets = append(targets, n)
		}
	}
	for _, n := range targets {
		if e = c.publish(n, body, status); e != nil {
			return e
		}
	}
	fmt.Printf("UNIMATRIX_REPORT_RESULT run=%d attempt=%d status=%s targets=%d\n", r.ID, r.RunAttempt, status, len(targets))
	return nil
}
func main() {
	if e := execute(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
