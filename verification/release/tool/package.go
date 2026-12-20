package main

// package: build a flat, inspectable release candidate on a runner, never publish it.
// Replaces verification/release/package.py and writes the same files byte for byte.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

func runPackage() error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	out := filepath.Join(cwd, "release-candidate")
	assets := filepath.Join(out, "assets")
	if err := os.MkdirAll(out, 0o777); err != nil {
		return err
	}
	if err := os.Mkdir(assets, 0o777); err != nil {
		return err
	}
	source, ok := os.LookupEnv("GITHUB_SHA")
	if !ok {
		return errors.New("missing GITHUB_SHA")
	}
	version := "0.1.0-candidate"
	run := func(args ...string) ([]byte, error) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stderr = os.Stderr
		output, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", strings.Join(args, " "), err)
		}
		return output, nil
	}
	save := func(name string, data []byte) error { return os.WriteFile(filepath.Join(assets, name), data, 0o666) }
	copyAs := func(from, name string) error {
		data, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		return save(name, data)
	}
	for _, name := range []string{"ledger-original.bundle", "ledger-original-request.json", "ledger-fork.bundle", "ledger-fork-request.json", "ledger-demo.json", "ledger-LICENSE", "ledger-README.txt", "ledger-provenance.json"} {
		if err := copyAs("ledger-release/"+name, name); err != nil {
			return err
		}
	}
	for _, c := range [][2]string{
		{"target/release/unimatrix", "unimatrix-linux-x86_64"},
		{"target/release/unimatrix-registry", "unimatrix-registry-linux-x86_64"},
		{"release-bindings/unimatrix_wasm.js", "unimatrix_wasm.js"},
		{"release-bindings/unimatrix_wasm_bg.wasm", "unimatrix_wasm_bg.wasm"},
		{"release-evidence/native-platform.json", "native-platform.json"},
		{"verification/release/verify.mjs", "verify-release.mjs"},
		{"LICENSE", "LICENSE"},
		{"Cargo.lock", "Cargo.lock"},
	} {
		if err := copyAs(c[0], c[1]); err != nil {
			return err
		}
	}
	for _, s := range []struct {
		name string
		args []string
	}{
		{"source.tar", []string{"git", "archive", "--format=tar", source}},
		{"rustc.txt", []string{"rustc", "-Vv"}},
		{"host-packages.txt", []string{"dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n"}},
	} {
		data, err := run(s.args...)
		if err != nil {
			return err
		}
		if err := save(s.name, data); err != nil {
			return err
		}
	}
	lddNative, err := run("ldd", "target/release/unimatrix")
	if err != nil {
		return err
	}
	lddRegistry, err := run("ldd", "target/release/unimatrix-registry")
	if err != nil {
		return err
	}
	libraries := slices.Concat([]byte("unimatrix\n"), lddNative, []byte("\nunimatrix-registry\n"), lddRegistry)
	if err := save("native-libraries.txt", libraries); err != nil {
		return err
	}
	raw, err := run("cargo", "metadata", "--locked", "--offline", "--format-version", "1")
	if err != nil {
		return err
	}
	metadata, err := parseJSON(raw, true, false)
	if err != nil {
		return err
	}
	inventory, notices, missing, noticeSources, err := collectNotices(metadata)
	if err != nil {
		return err
	}
	if err := save("cargo-dependencies.json", []byte(dumps(inventory, styleIndent2)+"\n")); err != nil {
		return err
	}
	if err := save("THIRD-PARTY-NOTICES.txt", []byte(strings.Join(notices, "\n\n")+"\n")); err != nil {
		return err
	}
	review := object{{"missing_notice_files", missing}, {"companion_licence_sources", noticeSources},
		{"legal_compatibility", "not_established"}, {"external_tool_notices", "not_complete"}}
	if err := save("notice-review.json", []byte(dumps(review, styleDefault)+"\n")); err != nil {
		return err
	}
	if len(missing) > 0 {
		names := make([]string, len(missing))
		for i, m := range missing {
			names[i] = m.(string)
		}
		return errors.New("missing third-party licence texts: " + strings.Join(names, ", "))
	}
	listing, err := os.ReadDir(assets)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range listing {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	rows := []any{}
	for _, name := range names {
		role := "metadata"
		switch {
		case name == "unimatrix-linux-x86_64" || name == "unimatrix-registry-linux-x86_64":
			role = "native_linux_x86_64"
		case slices.Contains([]string{".js", ".wasm"}, parsePurePath(name).suffix()):
			role = "browser_wasm"
		case name == "source.tar":
			role = "source_archive"
		}
		data, err := os.ReadFile(filepath.Join(assets, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		rows = append(rows, object{{"name", name}, {"role", role}, {"sha256", "sha256:" + hex.EncodeToString(sum[:])}, {"size", len(data)}})
	}
	manifest := object{{"assets", rows}, {"schema", "unimatrix.release.v1"}, {"source", source}, {"version", version}}
	return os.WriteFile(filepath.Join(out, "manifest.json"), []byte(dumps(manifest, styleCompact)), 0o666)
}

type cargoPackage struct {
	value   object
	name    string
	version string
}

func collectNotices(metadata any) (inventory []any, notices []string, missing, noticeSources []any, err error) {
	all, err := index(metadata, "packages")
	if err != nil {
		return
	}
	list, err := asList(all)
	if err != nil {
		return
	}
	packages := make([]cargoPackage, len(list))
	for i, p := range list {
		var o object
		if o, err = asObject(p); err != nil {
			return
		}
		packages[i].value = o
		var name, version any
		if name, err = index(o, "name"); err != nil {
			return
		}
		if version, err = index(o, "version"); err != nil {
			return
		}
		if packages[i].name, err = asString(name); err != nil {
			return
		}
		if packages[i].version, err = asString(version); err != nil {
			return
		}
	}
	sorted := slices.Clone(packages)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].name != sorted[j].name {
			return sorted[i].name < sorted[j].name
		}
		return sorted[i].version < sorted[j].version
	})
	inventory, missing, noticeSources = []any{}, []any{}, []any{}
	for _, p := range sorted {
		row := object{}
		for _, k := range []string{"name", "version", "source", "license", "checksum"} {
			v, _ := p.value.get(k)
			row = append(row, member{k, v})
		}
		inventory = append(inventory, row)
		if v, _ := p.value.get("source"); !truthy(v) {
			continue
		}
		var manifestValue any
		if manifestValue, err = index(p.value, "manifest_path"); err != nil {
			return
		}
		var manifest string
		if manifest, err = asString(manifestValue); err != nil {
			return
		}
		base := parsePurePath(manifest).parent()
		var candidates []purePath
		// Exact upstream companion crates share the winapi-rs 0.3.9 root licences.
		// Their 0.4.0 published archives omit the declared licence files:
		// https://github.com/retep998/winapi-rs/tree/0.3.9/i686
		// https://github.com/retep998/winapi-rs/tree/0.3.9/x86_64
		if (p.name == "winapi-i686-pc-windows-gnu" || p.name == "winapi-x86_64-pc-windows-gnu") && p.version == "0.4.0" {
			var roots []cargoPackage
			for _, q := range packages {
				if q.name == "winapi" && q.version == "0.3.9" {
					roots = append(roots, q)
				}
			}
			if len(roots) != 1 {
				err = errors.New("missing exact winapi companion licence source")
				return
			}
			var rootManifest any
			if rootManifest, err = index(roots[0].value, "manifest_path"); err != nil {
				return
			}
			var rootPath string
			if rootPath, err = asString(rootManifest); err != nil {
				return
			}
			base = parsePurePath(rootPath).parent()
			candidates = []purePath{base.join("LICENSE-MIT"), base.join("LICENSE-APACHE")}
			for _, q := range candidates {
				if !isRegularFile(q) {
					err = errors.New("missing companion licence texts")
					return
				}
			}
			noticeSources = append(noticeSources, object{{"package", p.name + "@" + p.version}, {"licence_source", "winapi@0.3.9"},
				{"basis", "same upstream repository root licence, explicit exact-package exception"}})
		}
		if v, _ := p.value.get("license_file"); truthy(v) {
			var licenseFile string
			if licenseFile, err = asString(v); err != nil {
				return
			}
			candidates = append(candidates, base.join(licenseFile))
		}
		// Upstream v7.2.0 AUTHORS contains the licence grant and copyright notices:
		// https://github.com/r-efi/r-efi/blob/v7.2.0/AUTHORS
		if p.name == "r-efi" && p.version == "7.2.0" {
			candidates = append(candidates, base.join("AUTHORS"))
		}
		var listing []os.DirEntry
		if listing, err = os.ReadDir(base.String()); err != nil {
			return
		}
		for _, e := range listing {
			upper := strings.ToUpper(e.Name())
			for _, prefix := range []string{"LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"} {
				if strings.HasPrefix(upper, prefix) {
					candidates = append(candidates, base.join(e.Name()))
					break
				}
			}
		}
		var texts []string
		if texts, err = readNotices(candidates, base); err != nil {
			return
		}
		if len(texts) == 0 {
			missing = append(missing, p.name+"@"+p.version)
		}
		var licence string
		v, _ := p.value.get("license")
		if licence, err = pyStr(v); err != nil {
			return
		}
		notices = append(notices, p.name+" "+p.version+" ["+licence+"]\n"+strings.Join(texts, "\n"))
	}
	return
}

func readNotices(candidates []purePath, base purePath) ([]string, error) {
	unique := map[string]purePath{}
	for _, q := range candidates {
		unique[q.String()] = q
	}
	ordered := make([]purePath, 0, len(unique))
	for _, q := range unique {
		ordered = append(ordered, q)
	}
	sort.Slice(ordered, func(i, j int) bool { return comparePaths(ordered[i], ordered[j]) < 0 })
	resolvedBase, err := resolve(base)
	if err != nil {
		return nil, err
	}
	var texts []string
	for _, q := range ordered {
		if info, err := os.Lstat(q.String()); err == nil && info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !isRegularFile(q) {
			continue
		}
		resolved, err := resolve(q)
		if err != nil {
			return nil, err
		}
		if !isRelativeTo(resolved, resolvedBase) {
			continue
		}
		info, err := os.Stat(q.String())
		if err != nil {
			return nil, err
		}
		if info.Size() > 1048576 {
			return nil, errors.New("oversized third-party notice")
		}
		data, err := os.ReadFile(q.String())
		if err != nil {
			return nil, err
		}
		text, err := readText(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", q, err)
		}
		texts = append(texts, q.name()+"\n"+text)
	}
	return texts, nil
}

// readText is Path.read_text() under a UTF-8 locale: strict decoding and universal
// newlines.
func readText(data []byte) (string, error) {
	if !utf8.Valid(data) {
		return "", errors.New("notice is not valid UTF-8")
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	return string(data), nil
}

func isRegularFile(p purePath) bool {
	info, err := os.Stat(p.String())
	return err == nil && info.Mode().IsRegular()
}

// pyStrip is str.strip() with no arguments.
func pyStrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) })
}
