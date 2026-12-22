// MIT public GitHub host adapter. Mathematical checking and content IDs belong to Rust/Lean.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

type Proof struct {
	Slug, Name, Package, Source, Assets, Licence, Implementation string
	Bundle                                                       string `json:"bundle"`
	Inventory                                                    string `json:"inventory_sha256"`
	Assumptions                                                  []string
}
type Asset struct {
	Name, SHA256 string
	Size         int64
}
type Inventory struct {
	Schema, Source, Package string
	Assets                  []Asset
}
type Report struct {
	Outcome, Execution, Cleanup string
	Cached                      *bool
	Quiescent                   bool `json:"quiescence_before_cleanup"`
	Expected                    map[string]string
	Results                     map[string]string
	ExecutionID                 string `json:"execution_id"`
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func read(p string) []byte     { b, e := os.ReadFile(p); must(e); return b }
func hash(b []byte) string     { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func write(p string, b []byte) { must(os.WriteFile(p, b, 0600)) }
func encode(v any) []byte      { b, e := json.Marshal(v); must(e); return b }
func command(dir, bin string, args ...string) []byte {
	c := exec.Command(bin, args...)
	c.Dir = dir
	return checkedOutput(c)
}
func checkedOutput(c *exec.Cmd) []byte {
	b, e := c.Output()
	if e != nil {
		detail := string(b)
		if ee, ok := e.(*exec.ExitError); ok {
			detail += string(ee.Stderr)
		}
		if len(detail) > 2500 {
			detail = detail[len(detail)-2500:]
		}
		panic(fmt.Sprintf("command failed: %v: %s", e, detail))
	}
	return bytes.TrimSpace(b)
}
func selectProof(b []byte, slug string) (Proof, error) {
	var c struct {
		Schema string
		Proofs []Proof
	}
	if e := json.Unmarshal(b, &c); e != nil {
		return Proof{}, e
	}
	var p Proof
	n := 0
	for _, v := range c.Proofs {
		if v.Slug == slug {
			p = v
			n++
		}
	}
	if c.Schema != "unimatrix.catalogue.v1" || n != 1 || !regexp.MustCompile(`^umx:1:package:sha256:[a-f0-9]{64}$`).MatchString(p.Package) || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(p.Inventory) || !regexp.MustCompile(`^https://github\.com/abakuc/unimatrix/releases/download/[a-zA-Z0-9.-]+/$`).MatchString(p.Assets) || p.Licence == "" || len(p.Assumptions) == 0 || p.Implementation != "not_evaluated" {
		return p, fmt.Errorf("unknown, ambiguous or invalid catalogue proof")
	}
	if p.Bundle == "" {
		p.Bundle = "convergence.bundle"
	}
	if !regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}\.bundle$`).MatchString(p.Bundle) {
		return p, fmt.Errorf("invalid bundle filename")
	}
	return p, nil
}
func admitReport(b []byte, expected map[string]string) (Report, error) {
	var r Report
	if e := json.Unmarshal(b, &r); e != nil {
		return r, e
	}
	if r.Outcome != "accepted" || r.Execution != "performed" || r.Cached == nil || *r.Cached || r.Cleanup != "confirmed" || !r.Quiescent || !reflect.DeepEqual(r.Expected, expected) || r.Results["mathematical"] != "passed" || r.Results["implementation"] != "not_evaluated" || r.Results["specification"] != "not_evaluated" || r.ExecutionID == "" {
		return r, fmt.Errorf("fresh bound mathematical report required")
	}
	return r, nil
}
func inventory(b []byte, p Proof) (Inventory, error) {
	var v Inventory
	if hash(b) != p.Inventory {
		return v, fmt.Errorf("inventory digest")
	}
	if e := json.Unmarshal(b, &v); e != nil {
		return v, e
	}
	if v.Schema != "unimatrix.public-knowledge-example.v1" || v.Source != p.Source || v.Package != p.Package {
		return v, fmt.Errorf("inventory binding")
	}
	return v, nil
}
func download(url string, limit int64) []byte {
	allowed := func(r *http.Request) bool {
		return r.URL.Scheme == "https" && (r.URL.Host == "github.com" || r.URL.Host == "release-assets.githubusercontent.com") && r.URL.User == nil && r.URL.Fragment == ""
	}
	req, e := http.NewRequest("GET", url, nil)
	must(e)
	if !allowed(req) {
		panic("unsupported transport")
	}
	client := http.Client{Timeout: 90 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || !allowed(r) {
			return fmt.Errorf("redirect refused")
		}
		return nil
	}}
	resp, e := client.Do(req)
	must(e)
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength > limit {
		panic("asset unavailable or oversized")
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	must(e)
	if int64(len(b)) > limit {
		panic("asset limit")
	}
	return b
}

// Only the authenticated verifier runs in this network namespace. Fetching
// and authenticating the public assets has already completed.
func offlineCommand(cli, bundle, request, installation, sandbox, sandboxHash, output string) *exec.Cmd {
	c := exec.Command("/usr/bin/sudo", "-n", "/usr/bin/unshare", "--net", "--",
		"/usr/sbin/runuser", "-u", "runner", "--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8",
		cli, "verify-lean", "--offline", bundle, "--request", request, "--installation", installation,
		"--sandbox", sandbox, "--sandbox-sha256", sandboxHash, "--evidence-directory", output)
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	return c
}

func missingClosure(exit int, stdout, stderr []byte) bool {
	return exit == 4 && len(bytes.TrimSpace(stdout)) == 0 && bytes.Equal(bytes.TrimSpace(stderr), []byte(`{"error":"local_io"}`))
}

func replay(work, output, cli, bundle, sandbox string) []byte {
	request := filepath.Join(work, "request.json")
	sandboxHash := hash(read(sandbox))
	missing := filepath.Join(work, "absent-lean")
	refused := filepath.Join(output, "missing-execution")
	for _, p := range []string{missing, refused} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			panic("missing-closure control requires absent paths")
		}
	}
	control := offlineCommand(cli, bundle, request, missing, sandbox, sandboxHash, refused)
	out, err := control.Output()
	failure, ok := err.(*exec.ExitError)
	if !ok || !missingClosure(failure.ExitCode(), out, failure.Stderr) {
		panic("unexpected missing-closure result")
	}
	if _, err := os.Lstat(refused); !os.IsNotExist(err) {
		panic("missing closure created execution evidence")
	}
	write(filepath.Join(output, "missing-closure.json"), failure.Stderr)
	write(filepath.Join(output, "offline-inputs.json"), encode(map[string]any{
		"cli_sha256": hash(read(cli)), "sandbox_sha256": sandboxHash, "bundle_sha256": hash(read(bundle)),
		"request_sha256": hash(read(request)), "network": "unshare-net", "missing_closure_exit": failure.ExitCode(),
	}))
	write(filepath.Join(output, "request.json"), read(request))
	write(filepath.Join(output, "proof.bundle"), read(bundle))
	fmt.Println("UNIMATRIX_MISSING_CLOSURE exit=4 error=local_io execution=absent")
	return checkedOutput(offlineCommand(cli, bundle, request, filepath.Join(work, "lean-4.36.0-linux"), sandbox, sandboxHash, filepath.Join(output, "execution")))
}
func main() {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		panic("GitHub runner required")
	}
	action, e := filepath.Abs(os.Getenv("UMX_ACTION"))
	must(e)
	root := filepath.Clean(filepath.Join(action, "../.."))
	work := os.Getenv("UMX_WORK")
	workspace, e := filepath.EvalSymlinks(os.Getenv("GITHUB_WORKSPACE"))
	must(e)
	repo, source, run, attempt := os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_SHA"), os.Getenv("GITHUB_RUN_ID"), os.Getenv("GITHUB_RUN_ATTEMPT")
	if !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`).MatchString(repo) || !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(source) || !regexp.MustCompile(`^[0-9]+$`).MatchString(run) || !regexp.MustCompile(`^[0-9]+$`).MatchString(attempt) {
		panic("caller context")
	}
	if string(command(workspace, "git", "rev-parse", "HEAD")) != source {
		panic("checkout must match caller revision")
	}
	p, e := selectProof(read(filepath.Join(root, "catalogue/index.json")), os.Getenv("UMX_PROOF"))
	must(e)
	output := filepath.Join(work, "evidence")
	must(os.Mkdir(output, 0700))
	command(work, "node", filepath.Join(root, "verification/release/public-download.mjs"))
	key, e := hex.DecodeString(strings.TrimSpace(string(read(filepath.Join(root, "verification/release/production-key.hex")))))
	must(e)
	write(filepath.Join(work, "release-key"), key)
	auth := command(work, "node", filepath.Join(root, "verification/release/verify.mjs"), filepath.Join(work, "public-release/release.dsse.json"), filepath.Join(work, "release-key"), "6c8b6b4d8396540cc8df52c48174df00035501dc", "0.1.0", filepath.Join(work, "public-release/assets"))
	write(filepath.Join(output, "verifier-authentication.json"), auth)
	cli := filepath.Join(work, "public-release/assets/unimatrix-linux-x86_64")
	must(os.Chmod(cli, 0700))
	ib := download(p.Assets+"inventory.json", 16384)
	inv, e := inventory(ib, p)
	must(e)
	write(filepath.Join(output, "knowledge-inventory.json"), ib)
	for _, name := range []string{p.Bundle, "request.json"} {
		var a Asset
		n := 0
		for _, x := range inv.Assets {
			if x.Name == name {
				a = x
				n++
			}
		}
		if n != 1 || a.Size < 1 || a.Size > 16777216 {
			panic("asset bounds")
		}
		b := download(p.Assets+name, a.Size)
		if int64(len(b)) != a.Size || hash(b) != a.SHA256 {
			panic("asset digest")
		}
		write(filepath.Join(work, name), b)
	}
	var request map[string]string
	must(json.Unmarshal(read(filepath.Join(work, "request.json")), &request))
	if request["package"] != p.Package {
		panic("request binding")
	}
	sandbox := filepath.Join(work, "bwrap-build/bwrap")
	raw := replay(work, output, cli, filepath.Join(work, p.Bundle), sandbox)
	report, e := admitReport(raw, request)
	must(e)
	retained := read(filepath.Join(output, "execution/result.json"))
	if !bytes.Equal(bytes.TrimSpace(retained), raw) {
		panic("retained report mismatch")
	}
	subject := map[string]any{"schema": "unimatrix.ci-source.v1", "repository": repo, "commit": source, "tree": string(command(workspace, "git", "rev-parse", "HEAD^{tree}"))}
	subjectPath := filepath.Join(output, "subject.json")
	write(subjectPath, encode(subject))
	subjectID := string(command(workspace, cli, "id", "subject", subjectPath))
	empirical := map[string]any{"classification": "not_evaluated"}
	if path := os.Getenv("UMX_TEST_REPORT"); path != "" {
		file, e := filepath.EvalSymlinks(filepath.Join(workspace, path))
		must(e)
		rel, e := filepath.Rel(workspace, file)
		must(e)
		if strings.HasPrefix(rel, "..") || rel == "." {
			panic("test report outside workspace")
		}
		st, e := os.Stat(file)
		must(e)
		if !st.Mode().IsRegular() || st.Size() > 4*1024*1024 {
			panic("test report bounds")
		}
		b := read(file)
		count, packages := 0, 0
		for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var r struct{ Action, Package, Test string }
			must(json.Unmarshal(line, &r))
			if r.Action == "fail" {
				panic("failed observation")
			}
			if r.Action == "pass" {
				if r.Test != "" {
					count++
				} else if r.Package != "" {
					packages++
				}
			}
		}
		if packages == 0 {
			panic("missing test observation")
		}
		empirical = map[string]any{"classification": "caller_supplied_test_report", "sha256": hash(b), "passed_cases": count, "passed_packages": packages, "independently_reproduced": false}
	}
	registration := map[string]any{"schema": "unimatrix.project-verification-reference.v1", "proof": p.Package, "proof_slug": p.Slug, "subject": subjectID, "repository": repo, "commit": source, "run": "https://github.com/" + repo + "/actions/runs/" + run, "attempt": attempt, "mathematical": "project_reported_pass", "implementation": "not_evaluated", "specification": "not_evaluated", "empirical": empirical, "report_sha256": hash(raw), "execution_id": report.ExecutionID, "cleanup": report.Cleanup, "cached": false, "independent_operator_verification": false, "publication": "requires_explicit_review", "evidence_retention_days": 30}
	registrationPath := filepath.Join(output, "registration.json")
	write(registrationPath, encode(registration))
	eid := string(command(workspace, cli, "id", "evidence", registrationPath))
	f, e := os.OpenFile(os.Getenv("GITHUB_OUTPUT"), os.O_APPEND|os.O_WRONLY, 0600)
	must(e)
	_, e = fmt.Fprintf(f, "evidence-directory=%s\npackage=%s\nevidence=%s\n", output, p.Package, eid)
	must(e)
	must(f.Close())
	f, e = os.OpenFile(os.Getenv("GITHUB_STEP_SUMMARY"), os.O_APPEND|os.O_WRONLY, 0600)
	must(e)
	_, e = fmt.Fprintf(f, "## Unimatrix: %s\n\n| Dimension | Result |\n| --- | --- |\n| Mathematical proof replay | Passed; freshly performed, not cached |\n| Specification mapping | Not evaluated |\n| Application correctness / refinement | Not evaluated |\n\nCommit: `%s`\n\nEvidence belongs to **%s**, [run %s](https://github.com/%s/actions/runs/%s). Artifacts expire after 30 days. Registration requires explicit disclosure review.\n\nPackage: `%s`\n\n", p.Name, source, repo, run, repo, run, p.Package)
	must(e)
	if empirical["classification"] == "caller_supplied_test_report" {
		_, e = fmt.Fprintf(f, "Application test observations: **%v passed test cases across %v packages**. Caller-supplied Go test events; not independent reproduction or formal implementation verification. Output events are not additional tests.\n\n", empirical["passed_cases"], empirical["passed_packages"])
		must(e)
	}
	for _, a := range p.Assumptions {
		_, e = fmt.Fprintf(f, "- %s\n", a)
		must(e)
	}
	must(f.Close())
	registration["evidence"] = eid
	fmt.Printf("UNIMATRIX_PROJECT_RESULT %s\n", encode(registration))
}
