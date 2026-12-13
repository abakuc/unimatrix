"""Check generated Cargo inventories against independently traversed metadata."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(bom, root, expected, target):
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        raise ValueError("unsupported inventory format")
    component = bom.get("metadata", {}).get("component", {})
    if (component.get("name"), component.get("version")) != root:
        raise ValueError("wrong inventory root")
    targets = [p.get("value") for p in bom.get("metadata", {}).get("properties", [])
               if p.get("name") == "cdx:rustc:sbom:target:triple"]
    if targets != [target]:
        raise ValueError("wrong inventory target")
    components = bom.get("components", [])
    pairs = [(c.get("name"), c.get("version")) for c in components]
    if len(pairs) != len(set(pairs)) or set(pairs) | {root} != expected:
        raise ValueError("dependency closure mismatch")


def main():
    target = sys.argv[1]
    if target not in ("x86_64-unknown-linux-gnu", "wasm32-unknown-unknown"):
        raise ValueError("unexpected target")
    source = os.environ["GITHUB_SHA"]
    if len(source) != 40 or any(c not in "0123456789abcdef" for c in source):
        raise ValueError("missing exact source")
    version = Path("sbom-evidence/generator-version.txt").read_text().strip()
    if version != "cargo-cyclonedx-cyclonedx 0.5.10":
        raise ValueError("unexpected generator version")
    generator_sha256 = Path("sbom-evidence/generator.sha256").read_text().split()[0]
    if len(generator_sha256) != 64 or any(c not in "0123456789abcdef" for c in generator_sha256):
        raise ValueError("missing generator digest")
    directory = Path("sbom-evidence") / target
    metadata_bytes = (directory / "metadata.json").read_bytes()
    metadata = json.loads(metadata_bytes)
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    expected_names = {"unimatrix", "unimatrix-core", "unimatrix-attestation", "unimatrix-wasm", "unimatrix-registry"}
    if {packages[i]["name"] for i in metadata["workspace_members"]} != expected_names:
        raise ValueError("unexpected workspace")
    records = []
    for member in metadata["workspace_members"]:
        visited, pending = set(), [member]
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            for edge in nodes[current]["deps"]:
                if any(k["kind"] != "dev" for k in edge["dep_kinds"]):
                    pending.append(edge["pkg"])
        expected = {(packages[i]["name"], packages[i]["version"]) for i in visited}
        package = packages[member]
        root = (package["name"], package["version"])
        path = Path(package["manifest_path"]).parent / "bom.json"
        data = path.read_bytes()
        bom = json.loads(data)
        check(bom, root, expected, target)
        wrong = copy.deepcopy(bom)
        wrong["metadata"]["component"]["name"] = "wrong-root"
        removed = copy.deepcopy(bom)
        removed["components"] = []
        wrong_target = copy.deepcopy(bom)
        wrong_target["metadata"]["properties"] = []
        for name, mutant in [("wrong-root", wrong), ("removed-components", removed), ("wrong-target", wrong_target)]:
            try:
                check(mutant, root, expected, target)
            except ValueError:
                pass
            else:
                raise ValueError("negative control accepted: " + name)
        shutil.copyfile(path, directory / (package["name"] + ".cdx.json"))
        records.append({"crate": package["name"], "components_including_root": len(expected),
                        "sha256": digest(data), "negative_controls": "rejected"})
    result = {"source": source, "target": target, "scope": "Cargo dependency inventory only; unsigned candidate",
              "lock_sha256": digest(Path("Cargo.lock").read_bytes()),
              "metadata_sha256": digest(metadata_bytes), "inventories": records,
              "generator_version": version, "generator_sha256": generator_sha256,
              "comparison_source_sha256": digest(Path(__file__).read_bytes()),
              "schema_validation": "format and closure checks only", "release": "not_performed"}
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("UNIMATRIX_INVENTORY " + json.dumps(result))


if __name__ == "__main__":
    main()
