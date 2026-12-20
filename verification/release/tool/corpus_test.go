package main

// Comparison corpus. Each case builds a workspace from the inputs defined here, runs
// one command in it and snapshots what the command wrote. The goldens under
// testdata/golden were captured once by running the retired Python scripts on the
// same workspaces (see testdata/golden/provenance.json); every case must match them byte
// for byte.
//
// RELEASE_TOOL_CORPUS=generate RELEASE_TOOL_CORPUS_DIR=<dir> writes the workspaces;
// RELEASE_TOOL_CORPUS=snapshot RELEASE_TOOL_CORPUS_DIR=<dir> turns the outputs the
// Python left there into goldens.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

const corpusSource = "0123456789abcdef0123456789abcdef01234567"

func TestMain(m *testing.M) {
	if os.Getenv("RELEASE_TOOL_AS_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type corpusCase struct {
	suite, name string
	setup       func(ws string) error
	// outputs are the workspace paths snapshotted after the run.
	outputs []string
	env     []string
	args    []string // release-tool arguments
	mask    bool     // mask comparison_source_sha256
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, mode)
}

func script(body string) []byte { return []byte("#!/bin/sh\n" + body + "\n") }

// zipBuilder writes archives, including deliberately malformed ones.
type zipEntry struct {
	name    string
	data    string
	mode    uint32
	method  uint16
	nonUTF8 bool
	flags   uint16
	raw     *zip.FileHeader // written with CreateRaw, data stored as given
}

func buildZip(entries []zipEntry) []byte {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, e := range entries {
		if e.raw != nil {
			f, err := w.CreateRaw(e.raw)
			if err != nil {
				panic(err)
			}
			f.Write([]byte(e.data))
			continue
		}
		h := &zip.FileHeader{Name: e.name, Method: e.method, NonUTF8: e.nonUTF8, ExternalAttrs: e.mode << 16, Flags: e.flags}
		f, err := w.CreateHeader(h)
		if err != nil {
			panic(err)
		}
		f.Write([]byte(e.data))
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func storedRaw(name, data string, crc uint32, size uint64) *zip.FileHeader {
	return &zip.FileHeader{Name: name, Method: zip.Store, CRC32: crc, CompressedSize64: uint64(len(data)), UncompressedSize64: size, ExternalAttrs: (0o100000 | 0o644) << 16}
}

// patchLocalName rewrites the first local header name equal to from (same length).
func patchLocalName(data []byte, from, to string) []byte {
	out := bytes.Clone(data)
	i := bytes.Index(out, []byte("PK\x03\x04"))
	for i >= 0 {
		n := int(binary.LittleEndian.Uint16(out[i+26:]))
		if string(out[i+30:i+30+n]) == from {
			copy(out[i+30:], to)
			return out
		}
		next := bytes.Index(out[i+4:], []byte("PK\x03\x04"))
		if next < 0 {
			break
		}
		i += 4 + next
	}
	panic("local name not found")
}

const regular = 0o100000 | 0o644

func extractCases() []corpusCase {
	file := func(name, data string) zipEntry {
		return zipEntry{name: name, data: data, mode: regular, method: zip.Deflate}
	}
	big := strings.Repeat("0123456789abcdef", 8192) // 128 KiB, two whole blocks
	cases := map[string][]byte{
		"bounded-regular-entry": buildZip([]zipEntry{{name: "release-candidate/assets/test", data: "fixture", mode: regular}}),
		"parent-traversal":      buildZip([]zipEntry{file("release-candidate/../../escape", "x")}),
		"absolute-path":         buildZip([]zipEntry{file("/release-candidate/assets/test", "x")}),
		"double-root":           buildZip([]zipEntry{file("//release-candidate/assets/test", "x")}),
		"unexpected-prefix":     buildZip([]zipEntry{file("other/test", "x")}),
		"symlink-entry":         buildZip([]zipEntry{{name: "release-candidate/assets/test", data: "x", mode: 0o120000 | 0o777}}),
		"device-entry":          buildZip([]zipEntry{{name: "release-candidate/assets/test", data: "x", mode: 0o020000 | 0o600}}),
		"fifo-entry":            buildZip([]zipEntry{{name: "release-candidate/assets/test", data: "x", mode: 0o010000 | 0o600}}),
		"duplicate-entry":       buildZip([]zipEntry{file("release-candidate/assets/test", "a"), file("release-candidate/assets/test", "b")}),
		"backslash":             buildZip([]zipEntry{file(`release-candidate/assets\test`, "x")}),
		"evidence-and-directories": buildZip([]zipEntry{
			{name: "release-candidate/", mode: 0o040755},
			{name: "release-candidate/assets/", mode: 0o040755},
			file("release-candidate/assets/one", "first\n"),
			{name: "release-candidate/assets/plain", data: "no mode bits", method: zip.Store},
			file("release-evidence/log.txt", "evidence\r\nline\n"),
			file("release-candidate/manifest.json", `{"assets":[]}`),
			{name: "release-evidence/empty/", mode: 0},
		}),
		"dot-segments":          buildZip([]zipEntry{file("release-candidate/./assets/a", "dot")}),
		"double-slash":          buildZip([]zipEntry{file("release-candidate//assets/a", "slash")}),
		"trailing-dot":          buildZip([]zipEntry{file("release-candidate/.", "file named like its directory")}),
		"normalised-duplicate":  buildZip([]zipEntry{file("release-candidate/a", "one"), file("release-candidate//a", "two")}),
		"cp437-name":            buildZip([]zipEntry{{name: "release-candidate/caf\x82-\x9a\xe1", data: "cp437", mode: regular, nonUTF8: true}}),
		"utf8-name":             buildZip([]zipEntry{file("release-candidate/naïve-☃", "utf8")}),
		"nul-in-name":           buildZip([]zipEntry{file("release-candidate/kept\x00/../../dropped", "nul")}),
		"directory-mode-file":   buildZip([]zipEntry{{name: "release-candidate/d", data: "dir mode, no slash", mode: 0o040755}}),
		"file-then-directory":   buildZip([]zipEntry{file("release-candidate/x", "file"), {name: "release-candidate/x/", mode: 0o040755}}),
		"directory-then-file":   buildZip([]zipEntry{{name: "release-candidate/y/", mode: 0o040755}, file("release-candidate/y", "file")}),
		"entry-under-file":      buildZip([]zipEntry{file("release-candidate/z", "file"), file("release-candidate/z/inner", "inner")}),
		"two-blocks":            buildZip([]zipEntry{file("release-candidate/big", big)}),
		"two-blocks-stored":     buildZip([]zipEntry{{name: "release-candidate/big", data: big, mode: regular, method: zip.Store}}),
		"empty-file":            buildZip([]zipEntry{file("release-candidate/empty", "")}),
		"bad-crc":               buildZip([]zipEntry{file("release-candidate/ok", "ok"), {raw: storedRaw("release-candidate/bad", "payload", 0x12345678, 7), data: "payload"}}),
		"zero-crc-field":        buildZip([]zipEntry{{raw: storedRaw("release-candidate/zero", "payload", 0, 7), data: "payload"}}),
		"bad-crc-two-blocks":    buildZip([]zipEntry{{raw: storedRaw("release-candidate/big", big, 1, uint64(len(big))), data: big}}),
		"declared-oversize":     buildZip([]zipEntry{{raw: storedRaw("release-candidate/huge", "tiny", 0, 1<<31), data: "tiny"}}),
		"declared-entry-limit":  buildZip([]zipEntry{{raw: storedRaw("release-candidate/huge", "tiny", 0, 536870913), data: "tiny"}}),
		"encrypted-flag":        buildZip([]zipEntry{{name: "release-candidate/secret", data: "x", mode: regular, method: zip.Store, flags: 1}}),
		"local-name-mismatch":   patchLocalName(buildZip([]zipEntry{file("release-candidate/aaaa", "x")}), "release-candidate/aaaa", "release-candidate/bbbb"),
		"not-a-zip":             []byte("this is not an archive"),
		"empty-archive":         buildZip(nil),
		"only-prefix-directory": buildZip([]zipEntry{{name: "release-evidence/", mode: 0o040755}}),
		"many-entries-at-limit": buildZip(manyEntries(256)),
		"too-many-entries":      buildZip(manyEntries(257)),
		"later-entry-unsafe":    buildZip([]zipEntry{file("release-candidate/first", "written"), file("release-candidate/../second", "refused")}),
		"prepended-data":        append([]byte("prefix bytes before the archive\n"), buildZip([]zipEntry{file("release-candidate/after-prefix", "x")})...),
	}
	var out []corpusCase
	for name, data := range cases {
		data := data
		digest := sha256.Sum256(data)
		admission := fmt.Sprintf(`{"artifact": {"id": 1, "digest": "sha256:%s"}}`, hex.EncodeToString(digest[:]))
		out = append(out, corpusCase{suite: "extract", name: name, args: []string{"extract"},
			outputs: []string{"promotion/extracted"},
			setup: func(ws string) error {
				if err := writeFile(filepath.Join(ws, "fixture.zip"), data, 0o644); err != nil {
					return err
				}
				if err := writeFile(filepath.Join(ws, "bin/gh"), script(`test "$*" = "api repos/abakuc/unimatrix/actions/artifacts/1/zip" || exit 9; exec cat fixture.zip`), 0o755); err != nil {
					return err
				}
				return writeFile(filepath.Join(ws, "promotion/admission.json"), []byte(admission), 0o644)
			}})
	}
	wrong := cases["bounded-regular-entry"]
	out = append(out, corpusCase{suite: "extract", name: "wrong-archive-digest", args: []string{"extract"}, outputs: []string{"promotion/extracted"},
		setup: func(ws string) error {
			writeFile(filepath.Join(ws, "fixture.zip"), wrong, 0o644)
			writeFile(filepath.Join(ws, "bin/gh"), script("exec cat fixture.zip"), 0o755)
			return writeFile(filepath.Join(ws, "promotion/admission.json"), []byte(`{"artifact": {"id": 1, "digest": "sha256:`+strings.Repeat("0", 64)+`"}}`), 0o644)
		}})
	out = append(out, corpusCase{suite: "extract", name: "string-artifact-id", args: []string{"extract"}, outputs: []string{"promotion/extracted"},
		setup: func(ws string) error {
			sum := sha256.Sum256(wrong)
			writeFile(filepath.Join(ws, "fixture.zip"), wrong, 0o644)
			writeFile(filepath.Join(ws, "bin/gh"), script(`test "$*" = "api repos/abakuc/unimatrix/actions/artifacts/77/zip" || exit 9; exec cat fixture.zip`), 0o755)
			return writeFile(filepath.Join(ws, "promotion/admission.json"), []byte(`{"artifact": {"id": "77", "digest": "sha256:`+hex.EncodeToString(sum[:])+`"}}`), 0o644)
		}})
	out = append(out, corpusCase{suite: "extract", name: "download-fails", args: []string{"extract"}, outputs: []string{"promotion"},
		setup: func(ws string) error {
			writeFile(filepath.Join(ws, "bin/gh"), script("echo partial; exit 4"), 0o755)
			return writeFile(filepath.Join(ws, "promotion/admission.json"), []byte(`{"artifact": {"id": 1, "digest": "sha256:00"}}`), 0o644)
		}})
	out = append(out, corpusCase{suite: "extract", name: "already-extracted", args: []string{"extract"}, outputs: []string{"promotion/extracted"},
		setup: func(ws string) error {
			sum := sha256.Sum256(wrong)
			writeFile(filepath.Join(ws, "fixture.zip"), wrong, 0o644)
			writeFile(filepath.Join(ws, "bin/gh"), script("exec cat fixture.zip"), 0o755)
			writeFile(filepath.Join(ws, "promotion/extracted/existing"), []byte("kept"), 0o644)
			return writeFile(filepath.Join(ws, "promotion/admission.json"), []byte(`{"artifact": {"id": 1, "digest": "sha256:`+hex.EncodeToString(sum[:])+`"}}`), 0o644)
		}})
	return out
}

func manyEntries(n int) []zipEntry {
	entries := make([]zipEntry, n)
	for i := range entries {
		entries[i] = zipEntry{name: fmt.Sprintf("release-candidate/assets/%d", i), data: "fixture", mode: regular}
	}
	return entries
}

// Ledger archives: the controls' fixture and variants that probe Python equality,
// strict JSON and the archive checks.

type ledgerVariant struct {
	name   string
	files  []namedFile
	zip    []byte // overrides files
	source string
	digest string
}

func ledgerDemo(source string, edit func(demo object, records []any)) []byte {
	files := ledgerControlFixture(source)
	d, _ := parseJSON(files[4].data, true, false)
	demo := d.(object)
	records, _ := demo.get("records")
	if edit != nil {
		edit(demo, records.([]any))
	}
	return []byte(dumps(demo, styleDefault))
}

func setField(o any, key string, value any) {
	obj := o.(object)
	for i := range obj {
		if obj[i].Key == key {
			obj[i].Value = value
			return
		}
	}
	panic("no field " + key)
}

func ledgerVariants() []ledgerVariant {
	source := strings.Repeat("a", 40)
	base := ledgerControlFixture(source)
	withDemo := func(demo []byte) []namedFile {
		return replaceFile(base, "ledger-demo.json", func([]byte) []byte { return demo })
	}
	withFile := func(name string, data []byte) []namedFile {
		return replaceFile(base, name, func([]byte) []byte { return data })
	}
	toZip := func(files []namedFile, method uint16) []byte {
		entries := make([]zipEntry, len(files))
		for i, f := range files {
			entries[i] = zipEntry{name: f.name, data: string(f.data), method: method}
		}
		return buildZip(entries)
	}
	var v []ledgerVariant
	add := func(name string, files []namedFile) { v = append(v, ledgerVariant{name: name, files: files}) }
	add("bounded-extraction", base)
	v = append(v, ledgerVariant{name: "wrong-source", files: base, source: strings.Repeat("b", 40)})
	v = append(v, ledgerVariant{name: "wrong-digest", files: base, digest: "sha256:" + strings.Repeat("0", 64)})
	add("missing-file", base[:len(base)-1])
	add("extra-file", append(append([]namedFile(nil), base...), namedFile{"extra", nil}))
	add("duplicate-entry", append(append([]namedFile(nil), base[:len(base)-1]...), base[4]))
	add("traversal", renamed(base, "ledger-LICENSE", "../ledger-LICENSE"))
	add("oversize-metadata", withFile("ledger-README.txt", bytes.Repeat([]byte("x"), 65537)))
	add("metadata-at-limit", withFile("ledger-README.txt", bytes.Repeat([]byte("x"), 65536)))
	add("modified-bundle", withFile("ledger-fork.bundle", []byte("changed")))
	add("operators-false", withDemo(ledgerDemo(source, func(d object, _ []any) { setField(d, "independent_operators", false) })))
	add("operators-float-zero", withDemo(bytes.Replace(ledgerDemo(source, nil), []byte(`"independent_operators": 0`), []byte(`"independent_operators": -0.0e5`), 1)))
	add("operators-one", withDemo(ledgerDemo(source, func(d object, _ []any) { setField(d, "independent_operators", 1) })))
	add("operators-string", withDemo(ledgerDemo(source, func(d object, _ []any) { setField(d, "independent_operators", "0") })))
	add("licence-null", withDemo(ledgerDemo(source, func(d object, _ []any) { setField(d, "licence", nil) })))
	add("extra-metadata-field", withDemo(append(bytes.TrimSuffix(ledgerDemo(source, nil), []byte("}")), []byte(`, "extra": 1}`)...)))
	add("missing-metadata-field", withDemo(bytes.Replace(ledgerDemo(source, nil), []byte(`, "scope": "fixture"`), nil, 1)))
	add("records-not-list", withDemo(ledgerDemo(source, func(d object, _ []any) { setField(d, "records", object{}) })))
	add("three-records", withDemo(ledgerDemo(source, func(d object, r []any) { setField(d, "records", append(r, r[0])) })))
	add("same-name-twice", withDemo(ledgerDemo(source, func(_ object, r []any) { setField(r[1], "name", "original") })))
	add("numeric-name", withDemo(ledgerDemo(source, func(_ object, r []any) { setField(r[1], "name", 7) })))
	add("list-name", withDemo(ledgerDemo(source, func(_ object, r []any) { setField(r[1], "name", []any{"fork"}) })))
	add("record-not-object", withDemo(ledgerDemo(source, func(d object, r []any) { setField(d, "records", []any{r[0], "fork"}) })))
	add("record-extra-field", withDemo(ledgerDemo(source, func(_ object, r []any) {
		r[0] = append(r[0].(object), member{"note", "x"})
	})))
	// Python equality: {"n": 1} == {"n": 1.0} == {"n": true}; key order is irrelevant.
	numeric := func(request, expected string) []namedFile {
		files := withFile("ledger-original-request.json", []byte(request))
		e, _ := parseJSON([]byte(expected), false, true)
		return replaceFile(files, "ledger-demo.json", func([]byte) []byte {
			return ledgerDemo(source, func(_ object, r []any) { setField(r[0], "expected", e) })
		})
	}
	add("request-int-vs-float", numeric(`{"n": 1, "m": [1, 2.5]}`, `{"m": [1.0, 2.50], "n": 1.0}`))
	add("request-bool-vs-int", numeric(`{"flag": true}`, `{"flag": 1}`))
	add("request-big-int-vs-float", numeric(`{"n": 9007199254740993}`, `{"n": 9007199254740992.0}`))
	add("request-string-vs-number", numeric(`{"n": "1"}`, `{"n": 1}`))
	add("request-null", numeric(`null`, `null`))
	add("request-nested-duplicate", numeric(`{"a": {"b": 1, "b": 1}}`, `{"a": {"b": 1}}`))
	add("request-trailing-data", numeric(`{"a": 1} {}`, `{"a": 1}`))
	add("request-whitespace", numeric(" \n\t{\"a\": 1}\r\n ", `{"a": 1}`))
	add("request-bom", numeric("\xef\xbb\xbf{\"a\": 1}", `{"a": 1}`))
	add("request-invalid-utf8", numeric("{\"a\": \"\xff\"}", `{"a": "x"}`))
	add("request-unicode-escape", numeric(`{"a": "\u00e9\ud83d\ude00"}`, `{"a": "é😀"}`))
	add("demo-duplicate-json", withDemo(append([]byte(`{"source":"x",`), ledgerDemo(source, nil)[1:]...)))
	add("demo-bom", withDemo(append([]byte("\xef\xbb\xbf"), ledgerDemo(source, nil)...)))
	add("bundle-hash-uppercase", withDemo(ledgerDemo(source, func(_ object, r []any) {
		h, _ := r[0].(object).get("bundle_sha256")
		setField(r[0], "bundle_sha256", strings.ToUpper(h.(string)))
	})))
	add("bundle-at-limit", replaceFile(withFile("ledger-original.bundle", bytes.Repeat([]byte{7}, 16*1024*1024)), "ledger-demo.json", func([]byte) []byte {
		sum := sha256.Sum256(bytes.Repeat([]byte{7}, 16*1024*1024))
		return ledgerDemo(source, func(_ object, r []any) { setField(r[0], "bundle_sha256", hex.EncodeToString(sum[:])) })
	}))
	add("bundle-over-limit", withFile("ledger-original.bundle", bytes.Repeat([]byte{7}, 16*1024*1024+1)))
	v = append(v, ledgerVariant{name: "stored-entries", zip: toZip(base, zip.Store)})
	symlink := make([]zipEntry, len(base))
	directory := make([]zipEntry, len(base))
	encrypted := make([]zipEntry, len(base))
	modeZero := make([]zipEntry, len(base))
	for i, f := range base {
		symlink[i] = zipEntry{name: f.name, data: string(f.data), method: zip.Deflate}
		directory[i], encrypted[i], modeZero[i] = symlink[i], symlink[i], symlink[i]
		modeZero[i].mode = regular
	}
	symlink[6].mode = 0o120000 | 0o777
	directory[5].name = "ledger-README.txt/"
	encrypted[0].flags = 1
	v = append(v, ledgerVariant{name: "symlink", zip: buildZip(symlink)},
		ledgerVariant{name: "directory-entry", zip: buildZip(directory)},
		ledgerVariant{name: "encrypted-flag", zip: buildZip(encrypted)},
		ledgerVariant{name: "regular-mode-bits", zip: buildZip(modeZero)})
	badCRC := make([]zipEntry, len(base))
	for i, f := range base {
		badCRC[i] = zipEntry{name: f.name, data: string(f.data), method: zip.Deflate}
	}
	badCRC[6] = zipEntry{raw: storedRaw("ledger-LICENSE", "fixture", 0, 7), data: "fixture"}
	v = append(v, ledgerVariant{name: "zero-crc-field", zip: buildZip(badCRC)})
	v = append(v, ledgerVariant{name: "not-a-zip", zip: []byte("PK not really")})
	v = append(v, ledgerVariant{name: "local-name-mismatch", zip: patchLocalName(toZip(base, zip.Deflate), "ledger-LICENSE", "ledger-LICENCE")})
	return v
}

func ledgerCases() []corpusCase {
	var out []corpusCase
	for _, variant := range ledgerVariants() {
		variant := variant
		data := variant.zip
		if data == nil {
			entries := make([]zipEntry, len(variant.files))
			for i, f := range variant.files {
				entries[i] = zipEntry{name: f.name, data: string(f.data), method: zip.Deflate}
			}
			data = buildZip(entries)
		}
		source := variant.source
		if source == "" {
			source = strings.Repeat("a", 40)
		}
		digest := variant.digest
		if digest == "" {
			sum := sha256.Sum256(data)
			digest = "sha256:" + hex.EncodeToString(sum[:])
		}
		out = append(out, corpusCase{suite: "ledger-unpack", name: variant.name, outputs: []string{"out"},
			setup: func(ws string) error {
				if err := writeFile(filepath.Join(ws, "case.zip"), data, 0o644); err != nil {
					return err
				}
				return writeFile(filepath.Join(ws, "case.args"), []byte(digest+"\n"+source+"\n"), 0o644)
			}})
	}
	return out
}

// runUnpackCase is the Go side of a ledger-unpack case: it writes the accepted files
// to out/, in archive order, as the capture harness does for the Python.
func runUnpackCase(ws string) (int, error) {
	data, err := os.ReadFile(filepath.Join(ws, "case.zip"))
	if err != nil {
		return 0, err
	}
	args, err := os.ReadFile(filepath.Join(ws, "case.args"))
	if err != nil {
		return 0, err
	}
	lines := strings.Split(string(args), "\n")
	files, err := unpackLedger(data, lines[0], lines[1])
	if err != nil {
		return 1, nil
	}
	if err := os.Mkdir(filepath.Join(ws, "out"), 0o755); err != nil {
		return 0, err
	}
	for i, f := range files {
		if err := os.WriteFile(filepath.Join(ws, "out", fmt.Sprintf("%d-%s", i, f.name)), f.data, 0o644); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

func ledgerDownloadCases() []corpusCase {
	const runID = "4242"
	files := ledgerControlFixture(corpusSource)
	files = replaceFile(files, "ledger-demo.json", func([]byte) []byte {
		return ledgerDemo(corpusSource, func(d object, _ []any) { setField(d, "run", runID) })
	})
	entries := make([]zipEntry, len(files))
	for i, f := range files {
		entries[i] = zipEntry{name: f.name, data: string(f.data), method: zip.Deflate}
	}
	archive := buildZip(entries)
	sum := sha256.Sum256(archive)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	run := func(id, sha, event, repo, status, conclusion string) string {
		return fmt.Sprintf(`{"id": %s, "head_sha": "%s", "event": "%s", "head_repository": {"full_name": "%s"}, "status": "%s", "conclusion": "%s", "run_attempt": 2}`,
			id, sha, event, repo, status, conclusion)
	}
	other := strings.Repeat("f", 40)
	runs := `{"total_count": 5, "workflow_runs": [` + strings.Join([]string{
		run("4100", corpusSource, "push", "abakuc/unimatrix", "completed", "failure"),
		run(runID, corpusSource, "workflow_dispatch", "abakuc/unimatrix", "completed", "success"),
		run("9999", other, "push", "abakuc/unimatrix", "completed", "failure"),
		run("9998", corpusSource, "pull_request", "abakuc/unimatrix", "completed", "failure"),
		run("9997", corpusSource, "push", "someone/unimatrix", "completed", "failure"),
		`{"id": 1, "head_sha": "` + other + `", "event": null, "head_repository": null}`,
	}, ", ") + `]}`
	artifactsWith := func(size, expired string) string {
		return `{"total_count": 3, "artifacts": [` +
			`{"id": 501, "name": "portable-ledger-` + corpusSource + `-1", "expired": false, "size_in_bytes": 10, "digest": "sha256:` + strings.Repeat("1", 64) + `"}, ` +
			`{"id": 502, "name": "portable-ledger-` + corpusSource + `-2", "expired": true, "size_in_bytes": 10, "digest": "sha256:` + strings.Repeat("2", 64) + `"}, ` +
			`{"id": 503, "name": "portable-ledger-` + corpusSource + `-2", "expired": ` + expired + `, "size_in_bytes": ` + size + `, "digest": "` + digest + `"}]}`
	}
	artifacts := func(size string) string { return artifactsWith(size, "0") }
	setup := func(runsJSON, artifactsJSON, check string) func(string) error {
		return func(ws string) error {
			for name, data := range map[string]string{"fixture/runs.json": runsJSON, "fixture/artifacts.json": artifactsJSON} {
				if err := writeFile(filepath.Join(ws, name), []byte(data), 0o644); err != nil {
					return err
				}
			}
			if err := writeFile(filepath.Join(ws, "fixture/artifact.zip"), archive, 0o644); err != nil {
				return err
			}
			gh := `case "$*" in
"api repos/abakuc/unimatrix/actions/workflows/checker-research.yml/runs?head_sha=` + corpusSource + `&per_page=100") exec cat fixture/runs.json ;;
"api repos/abakuc/unimatrix/actions/runs/` + runID + `/artifacts") exec cat fixture/artifacts.json ;;
"api repos/abakuc/unimatrix/actions/artifacts/503/zip") exec cat fixture/artifact.zip ;;
esac
echo "unexpected gh $*" >&2; exit 9`
			if err := writeFile(filepath.Join(ws, "bin/gh"), script(gh), 0o755); err != nil {
				return err
			}
			return writeFile(filepath.Join(ws, "target/release/unimatrix"), script(check), 0o755)
		}
	}
	passed := `test "$1 $2" = "prepare-check --offline" && test "$4" = "--request" && test -f "$3" && test -f "$5" || exit 9
printf '{"results": {"integrity": "passed", "mathematical": "not_evaluated"}, "x": %s}\n' 1`
	env := []string{"GITHUB_ACTIONS=true", "GITHUB_SHA=" + corpusSource}
	outputs := []string{"ledger-release", "ledger-artifact.zip"}
	return []corpusCase{
		{suite: "ledger-download", name: "retrieves", args: []string{"ledger-download"}, env: env, outputs: outputs, setup: setup(runs, artifacts("1000"), passed)},
		{suite: "ledger-download", name: "expired-float-zero", args: []string{"ledger-download"}, env: env, outputs: outputs, setup: setup(runs, artifactsWith("1000", "-0.0"), passed)},
		{suite: "ledger-download", name: "expired-string", args: []string{"ledger-download"}, env: env, outputs: outputs, setup: setup(runs, artifactsWith("1000", `"no"`), passed)},
		{suite: "ledger-download", name: "artifact-too-large", args: []string{"ledger-download"}, env: env, outputs: outputs, setup: setup(runs, artifacts("41943041"), passed)},
		{suite: "ledger-download", name: "integrity-not-passed", args: []string{"ledger-download"}, env: env, outputs: outputs,
			setup: setup(runs, artifacts("1000"), `printf '{"results": {"integrity": "failed", "mathematical": "not_evaluated"}}'`)},
		{suite: "ledger-download", name: "latest-run-failed", args: []string{"ledger-download"}, env: env, outputs: outputs,
			setup: setup(strings.Replace(runs, `"conclusion": "success"`, `"conclusion": "failure"`, 1), artifacts("1000"), passed)},
		{suite: "ledger-download", name: "not-on-actions", args: []string{"ledger-download"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: outputs, setup: setup(runs, artifacts("1000"), passed)},
	}
}

func controlsCases() []corpusCase {
	return []corpusCase{
		{suite: "controls", name: "release-extraction", args: []string{"extraction-controls"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: []string{"evidence"},
			setup: func(string) error { return nil }},
		{suite: "controls", name: "release-extraction-no-source", args: []string{"extraction-controls"}, outputs: []string{"evidence"},
			setup: func(string) error { return nil }},
		{suite: "controls", name: "ledger-extraction", args: []string{"ledger-controls"}, env: []string{"GITHUB_ACTIONS=true", "GITHUB_SHA=" + corpusSource},
			setup: func(string) error { return nil }},
		{suite: "controls", name: "ledger-extraction-local", args: []string{"ledger-controls"}, env: []string{"GITHUB_SHA=" + corpusSource},
			setup: func(string) error { return nil }},
	}
}

// Packaging: a synthetic workspace, fake host tools and a Cargo metadata document
// whose registry packages exercise every notice rule.

type fakePackage struct {
	name, version, license, licenseFile string
	source                              bool
	files                               map[string]string
}

func packageWorkspace(ws string, packages []fakePackage, extraRoot func(string) error) error {
	inputs := map[string]string{
		"ledger-release/ledger-original.bundle":       "original bundle",
		"ledger-release/ledger-original-request.json": `{"package": "original"}`,
		"ledger-release/ledger-fork.bundle":           "fork bundle",
		"ledger-release/ledger-fork-request.json":     `{"package": "fork"}`,
		"ledger-release/ledger-demo.json":             `{"schema": "unimatrix.ledger-release.v1"}`,
		"ledger-release/ledger-LICENSE":               "MIT fixture",
		"ledger-release/ledger-README.txt":            "readme",
		"ledger-release/ledger-provenance.json":       "{\n  \"source\": \"x\"\n}\n",
		"target/release/unimatrix":                    "\x7fELF native fixture",
		"target/release/unimatrix-registry":           "\x7fELF registry fixture",
		"release-bindings/unimatrix_wasm.js":          "export default 1;\n",
		"release-bindings/unimatrix_wasm_bg.wasm":     "\x00asm\x01\x00\x00\x00",
		"release-evidence/native-platform.json":       `{"glibc": "2.35"}`,
		"verification/release/verify.mjs":             "// verify\n",
		"LICENSE":                                     "MIT License\n",
		"Cargo.lock":                                  "# lock\n",
	}
	for name, data := range inputs {
		if err := writeFile(filepath.Join(ws, name), []byte(data), 0o644); err != nil {
			return err
		}
	}
	tools := map[string]string{
		"git":        `test "$*" = "archive --format=tar ` + corpusSource + `" || exit 9; printf 'tar\0fixture\0'`,
		"rustc":      `test "$*" = "-Vv" || exit 9; printf 'rustc 1.85.1 (fixture)\nhost: x86_64-unknown-linux-gnu\n'`,
		"dpkg-query": `test "$#" = 2 && test "$1" = -W && test "$2_" = "$(printf -- '-f=${Package}\t${Version}\t${Architecture}\n_')" || exit 9; printf 'libc6\t2.35\tamd64\nzlib1g\t1:1.2\tamd64\n'`,
		"ldd":        `printf '\tlinux-vdso.so.1 (0x0)\n\tlibc.so.6 => /lib/libc.so.6 (0x0) %s\n' "$1"`,
		"cargo":      `test "$*" = "metadata --locked --offline --format-version 1" || exit 9; exec sed "s|@ROOT@|$PWD|g" fixture/metadata.json`,
	}
	for name, body := range tools {
		if err := writeFile(filepath.Join(ws, "bin", name), script(body), 0o755); err != nil {
			return err
		}
	}
	var list []string
	for i, p := range packages {
		dir := filepath.Join(ws, "registry", fmt.Sprintf("%s-%s-%d", p.name, p.version, i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for name, data := range p.files {
			path := filepath.Join(dir, name)
			switch {
			case strings.HasPrefix(data, "symlink:"):
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					return err
				}
				if err := os.Symlink(strings.TrimPrefix(data, "symlink:"), path); err != nil {
					return err
				}
			case data == "dir":
				if err := os.MkdirAll(path, 0o755); err != nil {
					return err
				}
			default:
				if err := writeFile(path, []byte(data), 0o644); err != nil {
					return err
				}
			}
		}
		source := "null"
		if p.source {
			source = `"registry+https://github.com/rust-lang/crates.io-index"`
		}
		license := "null"
		if p.license != "" {
			license = dumps(p.license, styleDefault)
		}
		licenseFile := "null"
		if p.licenseFile != "" {
			licenseFile = dumps(p.licenseFile, styleDefault)
		}
		manifest := "@ROOT@/registry/" + filepath.Base(dir) + "/Cargo.toml"
		list = append(list, fmt.Sprintf(`{"name": %s, "version": %s, "id": "%s %s", "license": %s, "license_file": %s, "source": %s, "checksum": %s, "manifest_path": %s}`,
			dumps(p.name, styleDefault), dumps(p.version, styleDefault), p.name, p.version, license, licenseFile, source,
			map[bool]string{true: `"` + strings.Repeat("c", 64) + `"`, false: "null"}[p.source], dumps(manifest, styleDefault)))
	}
	metadata := `{"packages": [` + strings.Join(list, ", ") + `], "workspace_members": [], "version": 1}`
	if err := writeFile(filepath.Join(ws, "fixture/metadata.json"), []byte(metadata), 0o644); err != nil {
		return err
	}
	if extraRoot != nil {
		return extraRoot(ws)
	}
	return nil
}

func packageCases() []corpusCase {
	notices := []fakePackage{
		{name: "zeta", version: "1.0.0", license: "MIT", source: true, files: map[string]string{"LICENSE": "zeta licence\r\nwith CRLF\rand CR\n"}},
		{name: "alpha", version: "0.2.0", license: "MIT OR Apache-2.0", source: true, files: map[string]string{
			"LICENSE-MIT": "mit text", "LICENSE-APACHE": "apache text\n", "license.txt": "lower case\n", "Copying": "copying\n",
			"NOTICE.md": "\xef\xbb\xbfnotice with BOM ☃\n", "COPYRIGHT": "copyright\n", "README": "not a notice\n",
			"LICENSES": "dir", "LICENSES/MIT.txt": "inside a directory\n", "LICENSE-LINK": "symlink:LICENSE-MIT"}},
		{name: "alpha", version: "0.10.0", license: "Unicode-3.0", source: true, files: map[string]string{"LICENSE": "unicode é\n"}},
		{name: "beta", version: "2.0.0", source: true, licenseFile: "docs/TERMS.txt", files: map[string]string{"docs/TERMS.txt": "terms via license_file\n"}},
		{name: "gamma", version: "1.0.0", license: "MIT", source: true, licenseFile: "sub/../LICENSE", files: map[string]string{"LICENSE": "counted twice\n", "sub": "dir"}},
		{name: "delta", version: "1.0.0", license: "MIT", source: true, licenseFile: "../outside/LICENSE", files: map[string]string{"LICENSE": "inside\n"}},
		{name: "epsilon", version: "1.0.0", license: "MIT", source: true, licenseFile: "./LICENSE", files: map[string]string{"LICENSE": "dot license_file\n"}},
		{name: "winapi", version: "0.3.9", license: "MIT/Apache-2.0", source: true, files: map[string]string{"LICENSE-MIT": "winapi mit\n", "LICENSE-APACHE": "winapi apache\n"}},
		{name: "winapi-x86_64-pc-windows-gnu", version: "0.4.0", license: "MIT/Apache-2.0", source: true, files: map[string]string{"build.rs": "fn main() {}\n"}},
		{name: "winapi-i686-pc-windows-gnu", version: "0.4.0", license: "MIT/Apache-2.0", source: true, files: map[string]string{"build.rs": "fn main() {}\n"}},
		{name: "r-efi", version: "7.2.0", license: "MIT OR Apache-2.0 OR LGPL-2.1-or-later", source: true, files: map[string]string{"AUTHORS": "authors grant\n", "LICENSE": "r-efi licence\n"}},
		{name: "unimatrix", version: "0.1.0", license: "MIT", files: map[string]string{}},
		{name: "eta", version: "1.0.0", license: "MIT", source: true, licenseFile: "LICENSE/TEXT", files: map[string]string{"LICENSE/TEXT": "inside a LICENSE directory\n", "LICENSE-MIT": "beside it\n"}},
		{name: "ümlaut", version: "1.0.0", license: "MIT", source: true, files: map[string]string{"LICENSE": "unicode package name\n"}},
	}
	missing := append(append([]fakePackage(nil), notices...), fakePackage{name: "bare", version: "1.0.0", license: "MIT", source: true, files: map[string]string{"README": "no licence\n"}})
	invalid := []fakePackage{{name: "bad", version: "1.0.0", license: "MIT", source: true, files: map[string]string{"LICENSE": "\xff\xfe not utf-8"}}}
	oversize := []fakePackage{{name: "big", version: "1.0.0", license: "MIT", source: true, files: map[string]string{"LICENSE": strings.Repeat("x", 1048577)}}}
	return []corpusCase{
		{suite: "package", name: "notices", args: []string{"package"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: []string{"release-candidate"},
			setup: func(ws string) error {
				return packageWorkspace(ws, notices, func(ws string) error {
					return writeFile(filepath.Join(ws, "registry/outside/LICENSE"), []byte("outside\n"), 0o644)
				})
			}},
		{suite: "package", name: "missing-notice", args: []string{"package"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: []string{"release-candidate"},
			setup: func(ws string) error { return packageWorkspace(ws, missing, nil) }},
		{suite: "package", name: "invalid-utf8-notice", args: []string{"package"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: []string{"release-candidate"},
			setup: func(ws string) error { return packageWorkspace(ws, invalid, nil) }},
		{suite: "package", name: "oversized-notice", args: []string{"package"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: []string{"release-candidate"},
			setup: func(ws string) error { return packageWorkspace(ws, oversize, nil) }},
		{suite: "package", name: "missing-winapi-root", args: []string{"package"}, env: []string{"GITHUB_SHA=" + corpusSource}, outputs: []string{"release-candidate"},
			setup: func(ws string) error { return packageWorkspace(ws, notices[8:10], nil) }},
	}
}

// Inventory: a five-member workspace with normal, build and dev edges.

type inventoryCrate struct{ name, deps string }

func inventoryWorkspace(ws, target string, editBOM func(crate string, bom object) object, members []string) error {
	writeFile(filepath.Join(ws, "sbom-evidence/generator-version.txt"), []byte("cargo-cyclonedx-cyclonedx 0.5.10\n"), 0o644)
	writeFile(filepath.Join(ws, "sbom-evidence/generator.sha256"), []byte(strings.Repeat("e", 64)+"  /home/runner/.cargo/bin/cargo-cyclonedx\n"), 0o644)
	writeFile(filepath.Join(ws, "Cargo.lock"), []byte("# synthetic lock\n"), 0o644)
	type pkg struct{ name, version, dir string }
	all := []pkg{
		{"unimatrix", "0.1.0", "apps/cli"}, {"unimatrix-core", "0.1.0", "crates/core"}, {"unimatrix-attestation", "0.1.0", "crates/attestation"},
		{"unimatrix-wasm", "0.1.0", "crates/wasm"}, {"unimatrix-registry", "0.1.0", "apps/registry"},
		{"serde", "1.0.228", "registry/serde"}, {"sha2", "0.10.9", "registry/sha2"}, {"proptest", "1.6.0", "registry/proptest"}, {"cc", "1.2.0", "registry/cc"},
	}
	id := func(name string) string { return "id+" + name }
	deps := map[string][][2]string{ // pkg, kinds
		"unimatrix":             {{"unimatrix-core", "null"}, {"proptest", `"dev"`}},
		"unimatrix-core":        {{"serde", "null"}, {"sha2", "null"}, {"proptest", `"dev"`}},
		"unimatrix-attestation": {{"unimatrix-core", "null"}, {"cc", `"build"`}},
		"unimatrix-wasm":        {{"unimatrix-core", "null"}},
		"unimatrix-registry":    {{"unimatrix-attestation", "null"}, {"sha2", `"dev"`}},
		"sha2":                  {{"cc", `"build"`}},
	}
	var packages, nodes []string
	for _, p := range all {
		packages = append(packages, fmt.Sprintf(`{"name": "%s", "version": "%s", "id": "%s", "manifest_path": "@ROOT@/%s/Cargo.toml"}`, p.name, p.version, id(p.name), p.dir))
		var edges []string
		for _, d := range deps[p.name] {
			edges = append(edges, fmt.Sprintf(`{"pkg": "%s", "dep_kinds": [{"kind": %s, "target": null}]}`, id(d[0]), d[1]))
		}
		nodes = append(nodes, fmt.Sprintf(`{"id": "%s", "deps": [%s]}`, id(p.name), strings.Join(edges, ", ")))
	}
	if members == nil {
		members = []string{"unimatrix", "unimatrix-core", "unimatrix-attestation", "unimatrix-wasm", "unimatrix-registry"}
	}
	var memberIDs []string
	for _, m := range members {
		memberIDs = append(memberIDs, `"`+id(m)+`"`)
	}
	metadata := fmt.Sprintf(`{"packages": [%s], "workspace_members": [%s], "resolve": {"nodes": [%s], "root": null}, "version": 1}`,
		strings.Join(packages, ", "), strings.Join(memberIDs, ", "), strings.Join(nodes, ", "))
	// Relative manifest paths keep the metadata digest independent of the workspace.
	metadata = strings.ReplaceAll(metadata, "@ROOT@/", "")
	if err := writeFile(filepath.Join(ws, "sbom-evidence", target, "metadata.json"), []byte(metadata), 0o644); err != nil {
		return err
	}
	closure := map[string][]string{
		"unimatrix":             {"unimatrix-core", "serde", "sha2", "cc"},
		"unimatrix-core":        {"serde", "sha2", "cc"},
		"unimatrix-attestation": {"unimatrix-core", "serde", "sha2", "cc"},
		"unimatrix-wasm":        {"unimatrix-core", "serde", "sha2", "cc"},
		"unimatrix-registry":    {"unimatrix-attestation", "unimatrix-core", "serde", "sha2", "cc"},
	}
	versions := map[string]string{}
	for _, p := range all {
		versions[p.name] = p.version
	}
	for _, p := range all[:5] {
		var components []any
		for _, c := range closure[p.name] {
			components = append(components, object{{"type", "library"}, {"name", c}, {"version", versions[c]}, {"purl", "pkg:cargo/" + c + "@" + versions[c]}})
		}
		bom := object{{"bomFormat", "CycloneDX"}, {"specVersion", "1.5"}, {"version", 1},
			{"metadata", object{{"component", object{{"name", p.name}, {"version", p.version}, {"description", "Ünïcode"}}},
				{"properties", []any{object{{"name", "cdx:rustc:sbom:target:triple"}, {"value", target}}}}}},
			{"components", components}}
		if editBOM != nil {
			bom = editBOM(p.name, bom)
		}
		if err := writeFile(filepath.Join(ws, p.dir, "bom.json"), []byte(dumps(bom, styleIndent2)), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func inventoryCases() []corpusCase {
	env := []string{"GITHUB_SHA=" + corpusSource}
	mk := func(name, target string, edit func(string, object) object, members []string, args ...string) corpusCase {
		if len(args) == 0 {
			args = []string{target}
		}
		return corpusCase{suite: "inventory", name: name, args: append([]string{"candidate-inventory"}, args...), env: env, mask: true,
			outputs: []string{"sbom-evidence/" + target},
			setup:   func(ws string) error { return inventoryWorkspace(ws, target, edit, members) }}
	}
	on := func(crate string, f func(object) object) func(string, object) object {
		return func(c string, bom object) object {
			if c == crate {
				return f(bom)
			}
			return bom
		}
	}
	components := func(bom object) []any { v, _ := bom.get("components"); return v.([]any) }
	return []corpusCase{
		mk("x86_64", "x86_64-unknown-linux-gnu", nil, nil),
		mk("wasm32", "wasm32-unknown-unknown", nil, nil),
		mk("unexpected-target", "x86_64-unknown-linux-gnu", nil, nil, "aarch64-unknown-linux-gnu"),
		mk("duplicate-component", "x86_64-unknown-linux-gnu", on("unimatrix-core", func(b object) object {
			return setMember(b, "components", append(components(b), components(b)[0]))
		}), nil),
		mk("extra-component", "x86_64-unknown-linux-gnu", on("unimatrix-wasm", func(b object) object {
			return setMember(b, "components", append(components(b), object{{"name", "proptest"}, {"version", "1.6.0"}}))
		}), nil),
		mk("missing-component", "x86_64-unknown-linux-gnu", on("unimatrix-wasm", func(b object) object {
			return setMember(b, "components", components(b)[1:])
		}), nil),
		mk("root-listed-as-component", "x86_64-unknown-linux-gnu", on("unimatrix-wasm", func(b object) object {
			return setMember(b, "components", append(components(b), object{{"name", "unimatrix-wasm"}, {"version", "0.1.0"}}))
		}), nil),
		mk("numeric-version-component", "x86_64-unknown-linux-gnu", on("unimatrix-wasm", func(b object) object {
			return setMember(b, "components", append(components(b), object{{"name", "x"}, {"version", 1}}))
		}), nil),
		mk("wrong-root", "x86_64-unknown-linux-gnu", on("unimatrix", func(b object) object {
			m, _ := b.get("metadata")
			c, _ := m.(object).get("component")
			setMember(c.(object), "version", "0.2.0")
			return b
		}), nil),
		mk("wrong-target", "x86_64-unknown-linux-gnu", on("unimatrix-registry", func(b object) object {
			m, _ := b.get("metadata")
			setMember(m.(object), "properties", []any{object{{"name", "cdx:rustc:sbom:target:triple"}, {"value", "wasm32-unknown-unknown"}}})
			return b
		}), nil),
		mk("two-targets", "x86_64-unknown-linux-gnu", on("unimatrix-registry", func(b object) object {
			m, _ := b.get("metadata")
			p, _ := m.(object).get("properties")
			setMember(m.(object), "properties", append(p.([]any), p.([]any)[0]))
			return b
		}), nil),
		mk("wrong-format", "x86_64-unknown-linux-gnu", on("unimatrix", func(b object) object { return setMember(b, "specVersion", "1.6") }), nil),
		mk("no-components-key", "x86_64-unknown-linux-gnu", on("unimatrix-core", func(b object) object { return b[:len(b)-1] }), nil),
		mk("unexpected-workspace", "x86_64-unknown-linux-gnu", nil, []string{"unimatrix", "unimatrix-core", "unimatrix-attestation", "unimatrix-wasm"}),
		mk("duplicate-member", "x86_64-unknown-linux-gnu", nil, []string{"unimatrix", "unimatrix-core", "unimatrix-attestation", "unimatrix-wasm", "unimatrix-registry", "unimatrix"}),
	}
}

func allCases() []corpusCase {
	var all []corpusCase
	for _, group := range [][]corpusCase{extractCases(), controlsCases(), ledgerCases(), ledgerDownloadCases(), packageCases(), inventoryCases()} {
		all = append(all, group...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		return all[i].suite+"/"+all[i].name < all[j].suite+"/"+all[j].name
	})
	return all
}

var maskPattern = regexp.MustCompile(`"comparison_source_sha256": "[0-9a-f]{64}"`)

// snapshot renders a case's exit status, standard output and output files.
func snapshot(ws string, c corpusCase, status int, stdout []byte) (string, error) {
	mask := func(b []byte) []byte {
		if c.mask {
			return maskPattern.ReplaceAll(b, []byte(`"comparison_source_sha256": "<masked>"`))
		}
		return b
	}
	var b strings.Builder
	fmt.Fprintf(&b, "status: %d\nstdout:\n%s", min(status, 1), mask(stdout))
	if len(stdout) > 0 && !bytes.HasSuffix(stdout, []byte("\n")) {
		b.WriteString("\n<no newline>\n")
	}
	b.WriteString("files:\n")
	for _, root := range c.outputs {
		err := filepath.Walk(filepath.Join(ws, root), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				if os.IsNotExist(err) && path == filepath.Join(ws, root) {
					return nil
				}
				return err
			}
			rel, _ := filepath.Rel(ws, path)
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				fmt.Fprintf(&b, "l %q\n", rel)
			case info.IsDir():
				fmt.Fprintf(&b, "d %q\n", rel)
			default:
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				data = mask(data)
				sum := sha256.Sum256(data)
				fmt.Fprintf(&b, "f %q %d %s\n", rel, len(data), hex.EncodeToString(sum[:]))
				if len(data) <= 8192 && utf8.Valid(data) && !bytes.ContainsRune(data, 0) {
					for _, line := range strings.SplitAfter(string(data), "\n") {
						if line != "" {
							fmt.Fprintf(&b, "  | %q\n", line)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

func goldenPath(c corpusCase) string {
	return filepath.Join("testdata", "golden", c.suite, c.name+".txt")
}

func TestCorpusMatchesPythonGoldens(t *testing.T) {
	if os.Getenv("RELEASE_TOOL_CORPUS") != "" {
		t.Skip("corpus capture mode")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cases := allCases()
	goldens, _ := filepath.Glob("testdata/golden/*/*.txt")
	if len(goldens) != len(cases) {
		t.Errorf("%d goldens for %d cases", len(goldens), len(cases))
	}
	for _, c := range cases {
		t.Run(c.suite+"/"+c.name, func(t *testing.T) {
			want, err := os.ReadFile(goldenPath(c))
			if err != nil {
				t.Fatal(err)
			}
			ws := t.TempDir()
			if err := c.setup(ws); err != nil {
				t.Fatal(err)
			}
			var status int
			var stdout []byte
			if c.suite == "ledger-unpack" {
				if status, err = runUnpackCase(ws); err != nil {
					t.Fatal(err)
				}
			} else {
				cmd := exec.Command(self, c.args...)
				cmd.Dir = ws
				cmd.Env = append([]string{"RELEASE_TOOL_AS_MAIN=1", "PATH=" + ws + "/bin:/usr/bin:/bin", "HOME=" + ws, "LANG=C.UTF-8", "TMPDIR=" + os.TempDir()}, c.env...)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				stdout, err = cmd.Output()
				if exit, ok := err.(*exec.ExitError); ok {
					status = exit.ExitCode()
				} else if err != nil {
					t.Fatal(err)
				}
				t.Log(stderr.String())
			}
			got, err := snapshot(ws, c, status, stdout)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("differs from the Python golden %s\n--- got\n%s\n--- want\n%s", goldenPath(c), got, want)
			}
		})
	}
}

// TestCorpusCapture builds workspaces for the capture harness, or snapshots the
// outputs the Python left in them.
func TestCorpusCapture(t *testing.T) {
	mode, dir := os.Getenv("RELEASE_TOOL_CORPUS"), os.Getenv("RELEASE_TOOL_CORPUS_DIR")
	if mode == "" {
		t.Skip("set RELEASE_TOOL_CORPUS to generate or snapshot")
	}
	var plan strings.Builder
	for _, c := range allCases() {
		ws := filepath.Join(dir, c.suite, c.name)
		switch mode {
		case "generate":
			if err := os.MkdirAll(ws, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := c.setup(ws); err != nil {
				t.Fatal(err)
			}
			// suite, workspace, environment, arguments
			fmt.Fprintf(&plan, "%s|%s|%s|%s\n", c.suite, ws, strings.Join(c.env, " "), strings.Join(c.args, " "))
		case "snapshot":
			statusText, err := os.ReadFile(filepath.Join(ws, ".capture-status"))
			if err != nil {
				t.Fatal(err)
			}
			var status int
			fmt.Sscan(string(statusText), &status)
			stdout, err := os.ReadFile(filepath.Join(ws, ".capture-stdout"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := snapshot(ws, c, status, stdout)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeFile(goldenPath(c), []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if mode == "generate" {
		if err := os.WriteFile(filepath.Join(dir, "plan.tsv"), []byte(plan.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInventoryNamesItsOwnSource(t *testing.T) {
	source, err := os.ReadFile("inventory.go")
	if err != nil {
		t.Fatal(err)
	}
	if digestHex(source) != digestHex(inventorySource) {
		t.Fatal("embedded comparison source differs from inventory.go")
	}
}
