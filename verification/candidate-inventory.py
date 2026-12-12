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


def check(bom, root, expected):
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        raise ValueError("unsupported inventory format")
    component = bom.get("metadata", {}).get("component", {})
    if (component.get("name"), component.get("version")) != root:
        raise ValueError("wrong inventory root")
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
    directory = Path("sbom-evidence") / target
    metadata_bytes = (directory / "metadata.json").read_bytes()
    metadata = json.loads(metadata_bytes)
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    expected_names = {"unimatrix", "unimatrix-core", "unimatrix-attestation", "unimatrix-wasm"}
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
        check(bom, root, expected)
        wrong = copy.deepcopy(bom)
        wrong["metadata"]["component"]["name"] = "wrong-root"
        removed = copy.deepcopy(bom)
        removed["components"] = []
        for name, mutant in [("wrong-root", wrong), ("removed-components", removed)]:
            try:
                check(mutant, root, expected)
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
              "schema_validation": "format and closure checks only", "release": "not_performed"}
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("UNIMATRIX_INVENTORY " + json.dumps(result))


if __name__ == "__main__":
    main()
