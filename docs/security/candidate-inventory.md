# Candidate Cargo dependency inventory

The remote `candidate-sbom.yml` workflow generates CycloneDX 1.5 JSON for each
workspace crate at an exact source revision. It evaluates the default feature
selection separately for x86_64-unknown-linux-gnu and wasm32-unknown-unknown.
These are Cargo dependency inventories, not evidence that every crate builds or
executes on both targets. Native adapters remain Linux-specific.

The generator is cargo-cyclonedx 0.5.10, built with a separate pinned Rust 1.99.0
toolchain and its published lock. Metadata and generation use application Rust
1.85.1. Record actual generator/compiler versions and binary hashes. Fetch locked
dependencies first, then generate offline and require the application lockfile to
remain byte-identical. No generator is a runtime dependency of Unimatrix.

An independent Go traversal (`release-tool candidate-inventory`) of Cargo's target-filtered resolve graph selects
the root and transitive non-development edges. Each generated inventory must have
the same name/version set, the expected root identity, target and CycloneDX format/version.
Removed-component, wrong-root and wrong-target mutations must fail those checks. This is a
consistency check, not a complete independent CycloneDX schema validator, licence
opinion, vulnerability assessment or proof of the build's contents.

The graph includes build dependencies; it does not include Cargo dev dependencies,
the separately installed generator/toolchains, native OS libraries, trust stores,
Lean, Bubblewrap, browser binaries or the host supervisor. In particular the native
TLS system-library boundary is not made complete by a Cargo SBOM. A release needs
additional host/runtime inventory and notices. Cargo feature resolution and metadata
remain trusted inputs; a binary-reconstruction experiment is separate.

Artifacts retain original generated inventories, metadata, source/lock/tool hashes
and the comparison receipt for 30 days. They are unsigned candidate evidence, not
a published release, signed provenance or long-term archive. Repository permissions
remain read-only; no signing keys or publication authority are introduced. Existing
licence/advisory gates remain unchanged and separate from inventory generation.

The generator's upstream [pinned documentation](https://github.com/CycloneDX/cyclonedx-rust-cargo/blob/769fa7dc5d23ac39d58b3c198421f7bd48d2ef5f/cargo-cyclonedx/README.md)
describes Cargo metadata, target/feature selection and dependency handling. Its
Apache-2.0 licence applies to that external tool, not to Unimatrix's MIT software.
Run it only on the reviewed repository source, never as an arbitrary uploaded
Cargo-project inspection service.

The registry runtime adds a fifth explicit workspace root to the inventory comparison.
Native and WASM target inventories still describe dependency resolution, not a claim
that every workspace application executes on both targets. The registry is Linux-only.
Missing roots or dependencies continue to fail the negative controls.
