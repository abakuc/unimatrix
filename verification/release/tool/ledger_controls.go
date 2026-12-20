package main

// ledger-controls: adversarial extraction controls for ledger-download, executed only
// by remote qualification. Replaces verification/release/test-ledger-download.py and
// prints the same UNIMATRIX_LEDGER_EXTRACTION line.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

func ledgerControlFixture(source string) []namedFile {
	var files []namedFile
	var records []any
	for _, name := range []string{"original", "fork"} {
		bundle := []byte("fixture " + name)
		expected := object{{"package", name}}
		files = append(files, namedFile{"ledger-" + name + ".bundle", bundle},
			namedFile{"ledger-" + name + "-request.json", []byte(dumps(expected, styleDefault))})
		sum := sha256.Sum256(bundle)
		records = append(records, object{{"name", name}, {"expected", expected}, {"cleanup", "confirmed"},
			{"reported_mathematical", "passed"}, {"implementation", "not_evaluated"}, {"execution_id", "fixture"},
			{"bundle_sha256", hex.EncodeToString(sum[:])}})
	}
	demo := object{{"schema", "unimatrix.ledger-release.v1"}, {"source", source}, {"licence", "MIT"},
		{"independent_operators", 0}, {"records", records}, {"run", "1"}, {"scope", "fixture"}}
	return append(files, namedFile{"ledger-demo.json", []byte(dumps(demo, styleDefault))},
		namedFile{"ledger-README.txt", []byte("fixture")}, namedFile{"ledger-LICENSE", []byte("fixture")})
}

func ledgerControlArchive(entries []namedFile, symlink string) ([]byte, error) {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, e := range entries {
		header := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.name == symlink {
			header.ExternalAttrs = (0o120000 | 0o777) << 16
		}
		f, err := w.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// replaceFile returns the fixture with one file's content changed.
func replaceFile(files []namedFile, name string, change func([]byte) []byte) []namedFile {
	out := make([]namedFile, len(files))
	for i, f := range files {
		out[i] = f
		if f.name == name {
			out[i].data = change(f.data)
		}
	}
	return out
}

func runLedgerControls() error {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return errors.New("remote qualification only")
	}
	cases, err := ledgerControlCases()
	if err != nil {
		return err
	}
	sha, ok := os.LookupEnv("GITHUB_SHA")
	if !ok {
		return errors.New("missing GITHUB_SHA")
	}
	result := object{{"source", sha}, {"cases", cases},
		{"scope", "curated archive extraction and binding, not mathematical checking"}}
	fmt.Println("UNIMATRIX_LEDGER_EXTRACTION " + dumps(result, styleDefault))
	return nil
}

func ledgerControlCases() ([]any, error) {
	source := strings.Repeat("a", 40)
	files := ledgerControlFixture(source)
	cases := []any{}
	type option struct {
		entries  []namedFile
		expected bool
		digest   string
		source   string
		symlink  string
	}
	check := func(name string, o option) error {
		entries := o.entries
		if entries == nil {
			entries = files
		}
		data, err := ledgerControlArchive(entries, o.symlink)
		if err != nil {
			return err
		}
		digest := o.digest
		if digest == "" {
			sum := sha256.Sum256(data)
			digest = "sha256:" + hex.EncodeToString(sum[:])
		}
		src := o.source
		if src == "" {
			src = source
		}
		_, err = unpackLedger(data, digest, src)
		if accepted := err == nil; accepted != o.expected {
			return fmt.Errorf("ledger control %s: accepted=%v (%v)", name, accepted, err)
		}
		cases = append(cases, object{{"name", name}, {"expected_result_observed", true}})
		return nil
	}
	without := func(n int) []namedFile { return append([]namedFile(nil), files[:len(files)-n]...) }
	controls := []struct {
		name string
		o    option
	}{
		{"bounded-extraction", option{expected: true}},
		{"wrong-digest", option{digest: "sha256:" + strings.Repeat("0", 64)}},
		{"wrong-source", option{source: strings.Repeat("b", 40)}},
		{"missing-file", option{entries: without(1)}},
		{"extra-file", option{entries: append(without(0), namedFile{"extra", []byte{}})}},
		{"duplicate-entry", option{entries: append(without(1), namedFile{"ledger-demo.json", files[4].data})}},
		{"traversal", option{entries: renamed(files, "ledger-LICENSE", "../ledger-LICENSE")}},
		{"symlink", option{symlink: "ledger-LICENSE"}},
		{"oversize-metadata", option{entries: replaceFile(files, "ledger-README.txt", func([]byte) []byte { return bytes.Repeat([]byte("x"), 65537) })}},
		{"modified-bundle", option{entries: replaceFile(files, "ledger-fork.bundle", func([]byte) []byte { return []byte("changed") })}},
	}
	for _, c := range controls {
		if err := check(c.name, c.o); err != nil {
			return nil, err
		}
	}
	for _, change := range []struct {
		field string
		value any
	}{{"reported_mathematical", "failed"}, {"implementation", "passed"}, {"cleanup", "unconfirmed"}, {"expected", object{{"package", "wrong"}}}} {
		changed := replaceFile(files, "ledger-demo.json", func(b []byte) []byte {
			d, _ := parseJSON(b, true, false)
			demo := d.(object)
			records, _ := demo.get("records")
			first := records.([]any)[0].(object)
			for i := range first {
				if first[i].Key == change.field {
					first[i].Value = change.value
				}
			}
			return []byte(dumps(demo, styleDefault))
		})
		if err := check("wrong-"+change.field, option{entries: changed}); err != nil {
			return nil, err
		}
	}
	duplicate := replaceFile(files, "ledger-demo.json", func(b []byte) []byte { return append([]byte(`{"source":"x",`), b[1:]...) })
	if err := check("duplicate-json", option{entries: duplicate}); err != nil {
		return nil, err
	}
	return cases, nil
}

func renamed(files []namedFile, from, to string) []namedFile {
	out := make([]namedFile, len(files))
	for i, f := range files {
		out[i] = f
		if f.name == from {
			out[i].name = to
		}
	}
	return out
}
