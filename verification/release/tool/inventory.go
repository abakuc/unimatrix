package main

// candidate-inventory: check generated Cargo inventories against independently
// traversed metadata. Replaces verification/candidate-inventory.py. The output is
// the same apart from comparison_source_sha256, which is the digest of this file,
// the comparison's source, as it was the digest of the Python script.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed inventory.go
var inventorySource []byte

func digestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type pair struct{ name, version string }

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// getOr is d.get(key, fallback): d must be an object.
func getOr(v any, key string, fallback any) (any, error) {
	o, err := asObject(v)
	if err != nil {
		return nil, err
	}
	if value, ok := o.get(key); ok {
		return value, nil
	}
	return fallback, nil
}

// hashKey stands in for Python's hash equality of a JSON scalar in a set.
func hashKey(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "z", nil
	case string:
		return "s" + t, nil
	case []any, object:
		return "", errors.New("unhashable inventory component field")
	}
	n, ok := numberOf(v)
	if !ok {
		return "", errors.New("invalid number")
	}
	if !n.isInt {
		if f := n.f; f == float64(int64(f)) {
			return "n" + fmt.Sprint(int64(f)), nil
		}
		return "f" + formatNumber(n, false), nil
	}
	return "n" + n.i.String(), nil
}

func checkInventory(bom any, root pair, expected map[pair]bool, target string) error {
	format, err := dget(bom, "bomFormat")
	if err != nil {
		return err
	}
	spec, _ := dget(bom, "specVersion")
	if !pyEqual(format, "CycloneDX") || !pyEqual(spec, "1.5") {
		return errors.New("unsupported inventory format")
	}
	metadata, err := getOr(bom, "metadata", object{})
	if err != nil {
		return err
	}
	component, err := getOr(metadata, "component", object{})
	if err != nil {
		return err
	}
	name, err := dget(component, "name")
	if err != nil {
		return err
	}
	version, _ := dget(component, "version")
	if !pyEqual(name, root.name) || !pyEqual(version, root.version) {
		return errors.New("wrong inventory root")
	}
	metadata, err = getOr(bom, "metadata", object{})
	if err != nil {
		return err
	}
	propertiesValue, err := getOr(metadata, "properties", []any{})
	if err != nil {
		return err
	}
	properties, err := asList(propertiesValue)
	if err != nil {
		return err
	}
	var targets []any
	for _, p := range properties {
		n, err := dget(p, "name")
		if err != nil {
			return err
		}
		if pyEqual(n, "cdx:rustc:sbom:target:triple") {
			value, _ := dget(p, "value")
			targets = append(targets, value)
		}
	}
	if len(targets) != 1 || !pyEqual(targets[0], target) {
		return errors.New("wrong inventory target")
	}
	componentsValue, err := getOr(bom, "components", []any{})
	if err != nil {
		return err
	}
	components, err := asList(componentsValue)
	if err != nil {
		return err
	}
	keys := map[string]bool{}
	found := map[pair]bool{root: true}
	other := false
	for _, c := range components {
		n, err := dget(c, "name")
		if err != nil {
			return err
		}
		v, _ := dget(c, "version")
		kn, err := hashKey(n)
		if err != nil {
			return err
		}
		kv, err := hashKey(v)
		if err != nil {
			return err
		}
		keys[kn+"\x00"+kv] = true
		ns, okN := n.(string)
		vs, okV := v.(string)
		if okN && okV {
			found[pair{ns, vs}] = true
		} else {
			other = true
		}
	}
	if len(keys) != len(components) || other || len(found) != len(expected) {
		return errors.New("dependency closure mismatch")
	}
	for p := range found {
		if !expected[p] {
			return errors.New("dependency closure mismatch")
		}
	}
	return nil
}

// mutate returns a deep copy of bom with one change applied.
func mutate(bom any, change func(object)) any {
	raw := dumps(bom, styleDefault)
	copied, _ := parseJSON([]byte(raw), false, false)
	change(copied.(object))
	return copied
}

func setMember(o object, key string, value any) object {
	for i := range o {
		if o[i].Key == key {
			o[i].Value = value
			return o
		}
	}
	return append(o, member{key, value})
}

func runCandidateInventory(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: candidate-inventory <target>")
	}
	target := args[0]
	if target != "x86_64-unknown-linux-gnu" && target != "wasm32-unknown-unknown" {
		return errors.New("unexpected target")
	}
	source, ok := os.LookupEnv("GITHUB_SHA")
	if !ok {
		return errors.New("missing GITHUB_SHA")
	}
	if !isLowerHex(source, 40) {
		return errors.New("missing exact source")
	}
	versionBytes, err := os.ReadFile("sbom-evidence/generator-version.txt")
	if err != nil {
		return err
	}
	versionText, err := readText(versionBytes)
	if err != nil {
		return err
	}
	version := pyStrip(versionText)
	if version != "cargo-cyclonedx-cyclonedx 0.5.10" {
		return errors.New("unexpected generator version")
	}
	generatorBytes, err := os.ReadFile("sbom-evidence/generator.sha256")
	if err != nil {
		return err
	}
	generatorText, err := readText(generatorBytes)
	if err != nil {
		return err
	}
	fields := strings.FieldsFunc(generatorText, func(r rune) bool { return pyStrip(string(r)) == "" })
	if len(fields) == 0 {
		return errors.New("empty generator digest file")
	}
	generatorSHA := fields[0]
	if !isLowerHex(generatorSHA, 64) {
		return errors.New("missing generator digest")
	}
	directory := filepath.Join("sbom-evidence", target)
	metadataBytes, err := os.ReadFile(filepath.Join(directory, "metadata.json"))
	if err != nil {
		return err
	}
	metadata, err := parseJSON(metadataBytes, true, false)
	if err != nil {
		return err
	}
	packagesValue, err := index(metadata, "packages")
	if err != nil {
		return err
	}
	packageList, err := asList(packagesValue)
	if err != nil {
		return err
	}
	packages := map[string]object{}
	for _, p := range packageList {
		id, err := index(p, "id")
		if err != nil {
			return err
		}
		ids, err := asString(id)
		if err != nil {
			return err
		}
		packages[ids] = p.(object)
	}
	resolveValue, err := index(metadata, "resolve")
	if err != nil {
		return err
	}
	nodesValue, err := index(resolveValue, "nodes")
	if err != nil {
		return err
	}
	nodeList, err := asList(nodesValue)
	if err != nil {
		return err
	}
	nodes := map[string]object{}
	for _, n := range nodeList {
		id, err := index(n, "id")
		if err != nil {
			return err
		}
		ids, err := asString(id)
		if err != nil {
			return err
		}
		nodes[ids] = n.(object)
	}
	membersValue, err := index(metadata, "workspace_members")
	if err != nil {
		return err
	}
	memberList, err := asList(membersValue)
	if err != nil {
		return err
	}
	stringField := func(o object, key string) (string, error) {
		v, err := index(o, key)
		if err != nil {
			return "", err
		}
		return asString(v)
	}
	lookup := func(id any) (object, error) {
		s, err := asString(id)
		if err != nil {
			return nil, err
		}
		p, ok := packages[s]
		if !ok {
			return nil, fmt.Errorf("unknown package %q", s)
		}
		return p, nil
	}
	names := map[string]bool{}
	for _, m := range memberList {
		p, err := lookup(m)
		if err != nil {
			return err
		}
		name, err := stringField(p, "name")
		if err != nil {
			return err
		}
		names[name] = true
	}
	expectedNames := []string{"unimatrix", "unimatrix-core", "unimatrix-attestation", "unimatrix-wasm", "unimatrix-registry"}
	if len(names) != len(expectedNames) {
		return errors.New("unexpected workspace")
	}
	for _, n := range expectedNames {
		if !names[n] {
			return errors.New("unexpected workspace")
		}
	}
	records := []any{}
	for _, m := range memberList {
		memberID := m.(string)
		visited := map[string]bool{}
		pending := []string{memberID}
		for len(pending) > 0 {
			current := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			if visited[current] {
				continue
			}
			visited[current] = true
			node, ok := nodes[current]
			if !ok {
				return fmt.Errorf("unknown resolve node %q", current)
			}
			depsValue, err := index(node, "deps")
			if err != nil {
				return err
			}
			deps, err := asList(depsValue)
			if err != nil {
				return err
			}
			for _, edge := range deps {
				kindsValue, err := index(edge, "dep_kinds")
				if err != nil {
					return err
				}
				kinds, err := asList(kindsValue)
				if err != nil {
					return err
				}
				normal := false
				for _, k := range kinds {
					kind, err := index(k, "kind")
					if err != nil {
						return err
					}
					if !pyEqual(kind, "dev") {
						normal = true
						break
					}
				}
				if normal {
					pkg, err := index(edge, "pkg")
					if err != nil {
						return err
					}
					id, err := asString(pkg)
					if err != nil {
						return err
					}
					pending = append(pending, id)
				}
			}
		}
		expected := map[pair]bool{}
		for id := range visited {
			p, err := lookup(id)
			if err != nil {
				return err
			}
			name, err := stringField(p, "name")
			if err != nil {
				return err
			}
			version, err := stringField(p, "version")
			if err != nil {
				return err
			}
			expected[pair{name, version}] = true
		}
		pkg := packages[memberID]
		name, err := stringField(pkg, "name")
		if err != nil {
			return err
		}
		version, err := stringField(pkg, "version")
		if err != nil {
			return err
		}
		root := pair{name, version}
		manifest, err := stringField(pkg, "manifest_path")
		if err != nil {
			return err
		}
		path := parsePurePath(manifest).parent().join("bom.json").String()
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		bom, err := parseJSON(data, true, false)
		if err != nil {
			return err
		}
		if err := checkInventory(bom, root, expected, target); err != nil {
			return err
		}
		mutants := []struct {
			name string
			bom  any
		}{
			{"wrong-root", mutate(bom, func(o object) {
				metadata, _ := o.get("metadata")
				component, _ := metadata.(object).get("component")
				setMember(component.(object), "name", "wrong-root")
			})},
			{"removed-components", mutate(bom, func(o object) { setMember(o, "components", []any{}) })},
			{"wrong-target", mutate(bom, func(o object) {
				metadata, _ := o.get("metadata")
				setMember(metadata.(object), "properties", []any{})
			})},
		}
		for _, mutant := range mutants {
			if checkInventory(mutant.bom, root, expected, target) == nil {
				return errors.New("negative control accepted: " + mutant.name)
			}
		}
		if err := os.WriteFile(filepath.Join(directory, name+".cdx.json"), data, 0o666); err != nil {
			return err
		}
		records = append(records, object{{"crate", name}, {"components_including_root", len(expected)},
			{"sha256", digestHex(data)}, {"negative_controls", "rejected"}})
	}
	lock, err := os.ReadFile("Cargo.lock")
	if err != nil {
		return err
	}
	result := object{{"source", source}, {"target", target}, {"scope", "Cargo dependency inventory only; unsigned candidate"},
		{"lock_sha256", digestHex(lock)}, {"metadata_sha256", digestHex(metadataBytes)}, {"inventories", records},
		{"generator_version", version}, {"generator_sha256", generatorSHA},
		{"comparison_source_sha256", digestHex(inventorySource)},
		{"schema_validation", "format and closure checks only"}, {"release", "not_performed"}}
	if err := os.WriteFile(filepath.Join(directory, "result.json"), []byte(dumps(result, styleIndent2)+"\n"), 0o666); err != nil {
		return err
	}
	fmt.Println("UNIMATRIX_INVENTORY " + dumps(result, styleDefault))
	return nil
}
