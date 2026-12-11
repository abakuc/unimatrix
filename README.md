# Unimatrix

A network for portable, independently verifiable engineering knowledge.

Status: **Phase 0 design candidate; no verification implementation or release yet.**
Rust and MIT are the implementation decisions. Allium owns behaviour; Bend owns
formal model verification. Vinculum remains the engineering harness. Unimatrix
will not require an Abakuc account or service to verify a retained package.

Start with [the first contract](specs/local-verification.md),
[proof scope](proofs/README.md), [threat model](docs/security/threat-model.md)
and [remote qualification](docs/remote-qualification.md).
Internal repository discovery and local exploratory evidence are not part of this
public bootstrap. No proof or implementation pass is implied by this repository.

The first release target is an MIT-licensed Rust CLI that verifies a portable Bend
package offline. Hash validation, mathematical validity, specification mapping,
implementation correctness and reproduced evidence are separate claims. None is
established by the presence of a manifest or a successful build alone.

There is deliberately no placeholder verifier, empty crate tree, public submission
endpoint or distributed service. The proposed finite admission contract must pass
the documented gate before behaviour is implemented. Research and subsequent
milestones are not release capabilities.

Software, original specifications and documentation in this repository are MIT
licensed. Published knowledge retains its own licensing; see
[knowledge licensing](docs/knowledge-licensing.md).
