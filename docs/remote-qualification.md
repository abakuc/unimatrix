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
