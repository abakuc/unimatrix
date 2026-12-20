package main

// ledger-download: retrieve curated exact-source example assets on a GitHub runner,
// without executing them. Replaces verification/release/ledger-download.py.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

func bigInt(v int64) *big.Int { return big.NewInt(v) }

const ledgerMaxZip = 40 * 1024 * 1024

var ledgerNames = map[string]bool{
	"ledger-original.bundle": true, "ledger-original-request.json": true,
	"ledger-fork.bundle": true, "ledger-fork-request.json": true,
	"ledger-demo.json": true, "ledger-LICENSE": true, "ledger-README.txt": true,
}

type namedFile struct {
	name string
	data []byte
}

func strictJSON(data []byte) (any, error) { return parseJSON(data, true, true) }

// unpackLedger checks a curated ledger archive and returns its files in archive order.
func unpackLedger(data []byte, digest, source string) ([]namedFile, error) {
	sum := sha256.Sum256(data)
	if len(data) > ledgerMaxZip || "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("ledger artifact digest/size")
	}
	entries, err := openPyZip(data)
	if err != nil {
		return nil, err
	}
	if len(entries) != len(ledgerNames) {
		return nil, errors.New("ledger artifact entries")
	}
	var output []namedFile
	files := map[string][]byte{}
	for _, e := range entries {
		kind := e.mode & 0o170000
		_, seen := files[e.name]
		if !ledgerNames[e.name] || seen || e.isDir() || (kind != 0 && kind != 0o100000) || e.file.Flags&flagEncrypted != 0 {
			return nil, errors.New("ledger artifact path/type")
		}
		maximum := uint64(65536)
		if strings.HasSuffix(e.name, ".bundle") {
			maximum = 16 * 1024 * 1024
		}
		if e.size > maximum {
			return nil, errors.New("ledger entry limit")
		}
		in, err := e.open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(in, int64(maximum)+1))
		in.Close()
		if err != nil {
			return nil, err
		}
		if uint64(len(b)) != e.size || uint64(len(b)) > maximum {
			return nil, errors.New("ledger entry length")
		}
		files[e.name] = b
		output = append(output, namedFile{e.name, b})
	}
	d, err := strictJSON(files["ledger-demo.json"])
	if err != nil {
		return nil, err
	}
	demo, err := asObject(d)
	if err != nil {
		return nil, err
	}
	if !demo.hasExactly("schema", "source", "run", "records", "independent_operators", "licence", "scope") {
		return nil, errors.New("ledger metadata fields")
	}
	field := func(k string) any { v, _ := demo.get(k); return v }
	if !pyEqual(field("schema"), "unimatrix.ledger-release.v1") || !pyEqual(field("source"), source) ||
		!pyEqual(field("licence"), "MIT") || !pyEqual(field("independent_operators"), 0) {
		return nil, errors.New("ledger metadata binding")
	}
	records, ok := field("records").([]any)
	if !ok || len(records) != 2 {
		return nil, errors.New("ledger records")
	}
	names := map[string]bool{}
	for _, r := range records {
		name, err := dget(r, "name")
		if err != nil {
			return nil, err
		}
		switch n := name.(type) {
		case string:
			names[n] = true
		case []any, object:
			return nil, errors.New("unhashable ledger record name")
		default:
			names["\x00non-string"] = true
		}
	}
	if len(names) != 2 || !names["original"] || !names["fork"] {
		return nil, errors.New("ledger records")
	}
	for _, r := range records {
		record := r.(object)
		if !record.hasExactly("name", "expected", "cleanup", "reported_mathematical", "implementation", "execution_id", "bundle_sha256") {
			return nil, errors.New("ledger record fields")
		}
		get := func(k string) any { v, _ := record.get(k); return v }
		name := get("name").(string)
		request, err := strictJSON(files["ledger-"+name+"-request.json"])
		if err != nil {
			return nil, err
		}
		if !pyEqual(get("expected"), request) || !pyEqual(get("cleanup"), "confirmed") ||
			!pyEqual(get("reported_mathematical"), "passed") || !pyEqual(get("implementation"), "not_evaluated") {
			return nil, errors.New("ledger result binding")
		}
		bundle := sha256.Sum256(files["ledger-"+name+".bundle"])
		if !pyEqual(hex.EncodeToString(bundle[:]), get("bundle_sha256")) {
			return nil, errors.New("ledger bundle hash")
		}
	}
	return output, nil
}

func ghAPI(path string) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "api", path)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("gh api %s: %w", path, err)
	}
	return parseJSON(out, true, false)
}

var (
	sourcePattern = regexp.MustCompile(`^[a-f0-9]{40}$`)
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

func runLedgerDownload() error {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return errors.New("remote qualification only")
	}
	source, ok := os.LookupEnv("GITHUB_SHA")
	if !ok {
		return errors.New("missing GITHUB_SHA")
	}
	repo := "abakuc/unimatrix"
	if !sourcePattern.MatchString(source) {
		return errors.New("source")
	}
	deadline := time.Now().Add(900 * time.Second)
	var run any
	for {
		response, err := ghAPI("repos/" + repo + "/actions/workflows/checker-research.yml/runs?head_sha=" + source + "&per_page=100")
		if err != nil {
			return err
		}
		all, err := index(response, "workflow_runs")
		if err != nil {
			return err
		}
		list, err := asList(all)
		if err != nil {
			return err
		}
		var runs []any
		for _, r := range list {
			match, err := matchingRun(r, source, repo)
			if err != nil {
				return err
			}
			if match {
				runs = append(runs, r)
			}
		}
		if err := sortByIDDescending(runs); err != nil {
			return err
		}
		if len(runs) > 0 {
			status, err := index(runs[0], "status")
			if err != nil {
				return err
			}
			if pyEqual(status, "completed") {
				run = runs[0]
				conclusion, err := index(run, "conclusion")
				if err != nil {
					return err
				}
				if !pyEqual(conclusion, "success") {
					return errors.New("latest checker failed")
				}
				break
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("checker evidence unavailable")
		}
		time.Sleep(10 * time.Second)
	}
	runIDValue, err := index(run, "id")
	if err != nil {
		return err
	}
	runID, err := pyStr(runIDValue)
	if err != nil {
		return err
	}
	response, err := ghAPI("repos/" + repo + "/actions/runs/" + runID + "/artifacts")
	if err != nil {
		return err
	}
	allArtifacts, err := index(response, "artifacts")
	if err != nil {
		return err
	}
	artifactList, err := asList(allArtifacts)
	if err != nil {
		return err
	}
	attemptValue, err := index(run, "run_attempt")
	if err != nil {
		return err
	}
	attempt, err := pyStr(attemptValue)
	if err != nil {
		return err
	}
	var artifacts []any
	for _, a := range artifactList {
		name, err := index(a, "name")
		if err != nil {
			return err
		}
		if !pyEqual(name, "portable-ledger-"+source+"-"+attempt) {
			continue
		}
		expired, err := index(a, "expired")
		if err != nil {
			return err
		}
		if !truthy(expired) {
			artifacts = append(artifacts, a)
		}
	}
	if len(artifacts) != 1 {
		return errors.New("ledger artifact unavailable")
	}
	a := artifacts[0]
	sizeValue, err := index(a, "size_in_bytes")
	if err != nil {
		return err
	}
	size, ok := numberOf(sizeValue)
	if !ok {
		return errors.New("ledger artifact size is not a number")
	}
	if c, ok := cmpNumbers(size, pyNumber{isInt: true, i: bigInt(ledgerMaxZip)}); ok && c > 0 {
		return errors.New("ledger artifact bound")
	}
	digestValue, err := index(a, "digest")
	if err != nil {
		return err
	}
	digest, err := asString(digestValue)
	if err != nil {
		return err
	}
	if !digestPattern.MatchString(digest) {
		return errors.New("ledger artifact bound")
	}
	artifactIDValue, err := index(a, "id")
	if err != nil {
		return err
	}
	artifactID, err := pyStr(artifactIDValue)
	if err != nil {
		return err
	}
	// Stream to a runner-only bounded file; do not allocate unbounded API output.
	path := "ledger-artifact.zip"
	if err := downloadBounded(path, "repos/"+repo+"/actions/artifacts/"+artifactID+"/zip"); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	files, err := unpackLedger(data, digest, source)
	if err != nil {
		return err
	}
	var demoBytes []byte
	for _, f := range files {
		if f.name == "ledger-demo.json" {
			demoBytes = f.data
		}
	}
	d, err := parseJSON(demoBytes, true, false)
	if err != nil {
		return err
	}
	demoRun, err := dget(d, "run")
	if err != nil {
		return err
	}
	if !pyEqual(demoRun, runID) {
		return errors.New("ledger run binding")
	}
	out := "ledger-release"
	if err := os.Mkdir(out, 0o777); err != nil {
		return err
	}
	for _, f := range files {
		// unpackLedger admits only the seven fixed names; repeat the bound here.
		if !ledgerNames[f.name] || strings.Contains(f.name, "..") {
			return errors.New("ledger artifact path/type")
		}
		if err := os.WriteFile(filepath.Join(out, f.name), f.data, 0o666); err != nil {
			return err
		}
	}
	for _, name := range []string{"original", "fork"} {
		if err := checkLedgerIntegrity(out, name); err != nil {
			return err
		}
	}
	provenance := object{{"source", source}, {"checker_run", runIDValue}, {"artifact", artifactIDValue}, {"digest", digestValue},
		{"scope", "exact-source retrieval and integrity; historical checker result, no new mathematical reproduction"}}
	if err := os.WriteFile(filepath.Join(out, "ledger-provenance.json"), []byte(dumps(provenance, styleIndent2)+"\n"), 0o666); err != nil {
		return err
	}
	summary := object{{"source", source}, {"run", runIDValue}, {"artifact", artifactIDValue}, {"digest", digestValue}, {"files", len(files)}}
	fmt.Println("UNIMATRIX_LEDGER_DOWNLOAD " + dumps(summary, styleDefault))
	return nil
}

// matchingRun evaluates, with Python's short-circuit order, r['head_sha']==source and
// r['event'] in ('push','workflow_dispatch') and r['head_repository']['full_name']==repo.
func matchingRun(r any, source, repo string) (bool, error) {
	sha, err := index(r, "head_sha")
	if err != nil || !pyEqual(sha, source) {
		return false, err
	}
	event, err := index(r, "event")
	if err != nil || !(pyEqual("push", event) || pyEqual("workflow_dispatch", event)) {
		return false, err
	}
	headRepository, err := index(r, "head_repository")
	if err != nil {
		return false, err
	}
	fullName, err := index(headRepository, "full_name")
	if err != nil {
		return false, err
	}
	return pyEqual(fullName, repo), nil
}

func sortByIDDescending(runs []any) error {
	var sortErr error
	sort.SliceStable(runs, func(i, j int) bool {
		a, errA := index(runs[i], "id")
		b, errB := index(runs[j], "id")
		an, okA := numberOf(a)
		bn, okB := numberOf(b)
		if errA != nil || errB != nil || !okA || !okB {
			sortErr = errors.New("workflow run ids are not comparable")
			return false
		}
		c, _ := cmpNumbers(an, bn)
		return c > 0
	})
	if len(runs) == 1 {
		if _, err := index(runs[0], "id"); err != nil {
			return err
		}
	}
	return sortErr
}

func downloadBounded(path, apiPath string) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	defer out.Close()
	cmd := exec.Command("gh", "api", apiPath)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	watchdog := time.AfterFunc(120*time.Second, func() { cmd.Process.Kill() })
	waited := false
	defer func() {
		watchdog.Stop()
		if !waited {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	var count int
	block := make([]byte, 65536)
	for {
		n, readErr := stdout.Read(block)
		if n > 0 {
			count += n
			if count > ledgerMaxZip {
				return errors.New("ledger download limit")
			}
			if _, err := out.Write(block[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		waited = true
		if err != nil {
			return errors.New("ledger download failed")
		}
	case <-time.After(30 * time.Second):
		return errors.New("ledger download did not finish")
	}
	return out.Close()
}

func checkLedgerIntegrity(out, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "target/release/unimatrix", "prepare-check", "--offline",
		filepath.Join(out, "ledger-"+name+".bundle"), "--request", filepath.Join(out, "ledger-"+name+"-request.json"))
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("prepare-check %s: %w", name, err)
	}
	result, err := parseJSON(raw, true, false)
	if err != nil {
		return err
	}
	results, err := index(result, "results")
	if err != nil {
		return err
	}
	integrity, err := index(results, "integrity")
	if err != nil {
		return err
	}
	mathematical, err := index(results, "mathematical")
	if err != nil {
		return err
	}
	if !pyEqual(integrity, "passed") || !pyEqual(mathematical, "not_evaluated") {
		return errors.New("ledger integrity scope")
	}
	return nil
}
