package main

// extraction-controls: offline archive controls for extract; never retrieves a real
// artifact. Replaces conformance/release-extraction.py and writes the same
// evidence/release-extraction.json and UNIMATRIX_RELEASE_EXTRACTION line.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type archiveEntry struct {
	name string
	mode uint32 // st_mode, stored as external_attr >> 16
}

func runExtractionControls() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cases := []any{}
	test := func(name string, entries []archiveEntry, accept, digestWrong bool) error {
		root, err := os.MkdirTemp("", "release-extraction-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(root)
		if err := os.Mkdir(filepath.Join(root, "promotion"), 0o777); err != nil {
			return err
		}
		var data bytes.Buffer
		w := zip.NewWriter(&data)
		for _, e := range entries {
			f, err := w.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store, ExternalAttrs: e.mode << 16})
			if err != nil {
				return err
			}
			if _, err := f.Write([]byte("fixture")); err != nil {
				return err
			}
		}
		if err := w.Close(); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "fixture.zip"), data.Bytes(), 0o666); err != nil {
			return err
		}
		sum := sha256.Sum256(data.Bytes())
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if digestWrong {
			digest = "sha256:" + fmt.Sprintf("%064d", 0)
		}
		admission := dumps(object{{"artifact", object{{"id", 1}, {"digest", digest}}}}, styleDefault)
		if err := os.WriteFile(filepath.Join(root, "promotion/admission.json"), []byte(admission), 0o666); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "gh"), []byte("#!/bin/sh\nexec cat fixture.zip\n"), 0o700); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "extract")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "PATH="+root+":"+os.Getenv("PATH"))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		if ctx.Err() != nil {
			return fmt.Errorf("%s: extraction timed out", name)
		}
		if (runErr == nil) != accept {
			return fmt.Errorf("%s: %s", name, stderr.String())
		}
		cases = append(cases, object{{"name", name}, {"matched", true}})
		return nil
	}
	regular := func(name string) archiveEntry { return archiveEntry{name, 0o100000 | 0o600} }
	many := make([]archiveEntry, 257)
	for i := range many {
		many[i] = regular(fmt.Sprintf("release-candidate/assets/%d", i))
	}
	controls := []struct {
		name        string
		entries     []archiveEntry
		accept      bool
		digestWrong bool
	}{
		{"bounded-regular-entry", []archiveEntry{regular("release-candidate/assets/test")}, true, false},
		{"wrong-archive-digest", []archiveEntry{regular("release-candidate/assets/test")}, false, true},
		{"parent-traversal", []archiveEntry{regular("release-candidate/../../escape")}, false, false},
		{"absolute-path", []archiveEntry{regular("/release-candidate/assets/test")}, false, false},
		{"unexpected-prefix", []archiveEntry{regular("other/test")}, false, false},
		{"symlink-entry", []archiveEntry{{"release-candidate/assets/test", 0o120000 | 0o777}}, false, false},
		{"device-entry", []archiveEntry{{"release-candidate/assets/test", 0o020000 | 0o600}}, false, false},
		{"too-many-entries", many, false, false},
		{"duplicate-entry", []archiveEntry{regular("release-candidate/assets/test"), regular("release-candidate/assets/test")}, false, false},
	}
	for _, c := range controls {
		if err := test(c.name, c.entries, c.accept, c.digestWrong); err != nil {
			return err
		}
	}
	var source any
	if sha, ok := os.LookupEnv("GITHUB_SHA"); ok {
		source = sha
	}
	result := object{{"source", source}, {"cases", cases}, {"scope", "offline archive fixtures; no production artifact or publication"}}
	if err := os.MkdirAll("evidence", 0o777); err != nil {
		return err
	}
	if err := os.WriteFile("evidence/release-extraction.json", []byte(dumps(result, styleDefault)+"\n"), 0o666); err != nil {
		return err
	}
	fmt.Println("UNIMATRIX_RELEASE_EXTRACTION " + dumps(result, styleDefault))
	return nil
}
