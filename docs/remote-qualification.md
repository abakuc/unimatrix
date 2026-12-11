# Remote qualification

The development workstation coordinates; GitHub-hosted ARM64 runners execute
qualification. Builds, tool downloads, kernels, generated proofs and full evidence
stay on the runner and in the run's artifacts. Routine review queries status,
compact result logs and artifact metadata without downloading archives.

The Abakuc bootstrap control workflow lives in the private development-contracts
repository. It checks this public repository at an exact commit using an immutable
evaluator/tool/kernel selection and a separately maintained required manifest.
The candidate cannot remove required models or controls. This workflow is a
development dependency, not a runtime dependency for the planned public verifier.

The compact result reports run/attempt, control and candidate revisions, evaluator
identity, gate outcome, original receipt status/cleanup, and artifact identifiers.
Missing receipts stay missing; a job summary never substitutes for the proof gate.
Full input/output and failure evidence are retained with each run. An artifact
digest binds bytes; it does not establish mathematical truth or independent review.

Run artifacts have finite retention. The configured bootstrap period is 30 days;
record the actual expiry returned by GitHub. Longer preservation and independently
reproduced public proof bundles remain separate release work. No automatic local
backup, new storage service or indefinite retention is promised.

Private evaluator sources and operational discovery are not uploaded to this public
repository. No hosted consumer-facing verification service is enabled. A checked
finite model is separate from Rust implementation conformance, sandbox qualification
of arbitrary Lean workloads and independent operator reproduction.

## Integrity implementation checks

The public `integrity.yml` workflow is a new, explicitly reviewable implementation
qualification surface under the shared self-reviewed bootstrap authorisation. It
does not replace or change the protected Bend evaluator. It runs formatting,
Clippy, unit/integration/property tests, independent Go identity/canonical vectors,
WASM core compilation, a native build, cargo-deny and cargo-audit. WASM compilation
is not browser execution conformance. Property tests are not a formal proof or a
coverage-guided fuzz campaign. Its report explicitly retains these limits.

Application Rust 1.85.1, cargo-deny 0.22.3 and cargo-audit 0.23.0 are pinned.
Audit tools build/run with separate Rust 1.99.0; they do not change the application
compiler or lock. The latter tools
use the advisory database available during the run; their full output is retained.
Only pinned audit binaries are cached remotely, with their actual version and file
digests retained in each run. Advisory database contents are not cached by this workflow.
The application uses the committed Cargo.lock. Missing locks cause an intentional
failure after printing the generated source lock for review and commitment; they
never yield qualification success. Locally retrieving that small source file is
distinct from downloading an evidence archive.

The runner uses read-only repository permissions and no publication/signing secrets.
It does not execute submitted proof code. The uploaded binary is a candidate build,
not a signed release. Exact merged revisions must be requalified. Public CI is
candidate-controlled; bootstrap self-review is disclosed rather than represented
as independent review or independent operator verification.

The first candidate run `48780531125` passed implementation checks but failed when
cargo-deny 0.18.3 could not parse a CVSS 4 entry in the live advisory database.
Its failed evidence is retained. The replacement pins support the current database;
no advisory entries or acceptance conditions are removed. CLI integration tests also
run in a network namespace with networking disabled and Cargo offline.
