# Unimatrix

A network for portable, independently verifiable engineering knowledge.

Status: **Local package integrity implementation candidate; no release yet.**
Rust and MIT are the implementation decisions. Allium owns behaviour; Bend owns
formal model verification. Vinculum remains the engineering harness. Unimatrix
will not require an Abakuc account or service to verify a retained package.

Start with [the first contract](specs/local-verification.md),
[proof scope](proofs/README.md), [threat model](docs/security/threat-model.md)
and [remote qualification](docs/remote-qualification.md).
Internal repository discovery and local exploratory evidence are not part of this
public bootstrap. Qualification is scoped to exact commits and run evidence.

The first release target is an MIT-licensed Rust CLI that verifies a portable Bend
package offline. Hash validation, mathematical validity, specification mapping,
implementation correctness and reproduced evidence are separate claims. None is
established by the presence of a manifest or a successful build alone.

The current CLI checks bounded portable package integrity. It does not execute Bend
or Lean, validate signatures, or establish mathematical correctness. Requiring a
mathematical check fails with `checker_unavailable`. There is no public submission
endpoint or distributed service. Research and subsequent milestones are not release
capabilities.

Build with the pinned Rust toolchain: `cargo build --release --locked`. Development
qualification runs on GitHub; ordinary independent consumers can build locally.
Run `unimatrix --help` for commands and read the
[package contract](specs/package-integrity.md) and [format decision](docs/adr/0002-package-profile.md).

```
unimatrix id proof proof.bend
unimatrix pack manifest.json objects proof.bundle
unimatrix verify --offline proof.bundle --expect umx:1:package:sha256:<digest>
```

The manifest declares exact typed IDs for every required artifact. Store artifacts
under `objects/<kind>-<digest>`; the CLI validates their contents and recursively
includes parent/dependency packages. Every manifest field is required. See
[the canonical fixture](conformance/manifest.json) for schema shape; its payloads
are test strings, not a mathematical proof. Output creation refuses existing files.
Verification needs no account, network connection or Vinculum installation. That
statement currently applies to integrity only; independent offline mathematical
verification is still the first release milestone.

For proof-term objects larger than 1 MiB, `id --profile 2` and `pack --profile 2`
explicitly select the 4 MiB object profile. The complete bundle stays bounded at
16 MiB. Default commands retain profile 1 limits; object and package identities
remain independent of transport profile. See [ADR 0003](docs/adr/0003-proof-term-bundle-profile.md).

Software, original specifications and documentation in this repository are MIT
licensed. Published knowledge retains its own licensing; see
[knowledge licensing](docs/knowledge-licensing.md).

The deterministic core also [binds explicit checker inputs](specs/check-input-binding.md)
to a checked bundle. This selects immutable artifacts against caller requirements;
it does not execute or approve a mathematical checker.

`unimatrix prepare-check --offline proof.bundle --request request.json` binds
explicit requirements and produces a restricted Lean comparator configuration.
It executes no checker and reports mathematics as not evaluated. See the
[preflight contract](specs/lean-export-preflight.md) for request and policy schemas.

`unimatrix check-toolchain --offline proof.bundle --request request.json --installation DIRECTORY`
checks a Linux x86-64 installation snapshot against an explicitly selected toolchain
descriptor. It executes no tool and grants no mathematical verdict. See the
[installation contract](specs/toolchain-installation.md), including its quiescent-tree
assumption and the distinction between snapshot matching and execution isolation.
