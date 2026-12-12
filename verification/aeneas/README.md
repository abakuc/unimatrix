# Aeneas feasibility pilot

Status: scoped generated-function proof pilot qualified in PR 14; not a release
gate or proof of the production implementation. See the exact evidence and limits
in [qualification scope](QUALIFICATION.md).

Investigate an independently authored bounded ledger transfer with Rust 2024,
checked u64 arithmetic and explicit errors. This is a research example, not a
production ledger or evidence for the CLI implementation. Insufficient debit
funds and overflowing credit return errors without changing the input balances;
a successful result preserves the total interpreted as mathematical integers.
Zero transfers are allowed. No mutation, I/O, asynchronous code or unsafe Rust.

The existing mathematical-admission Allium contract remains applicable: translation
alone cannot set the checker fact or confer mathematical admission. Generated Lean
must receive separately stated and checked properties before formal verification is
claimed. A refinement to the full Allium contract is a further distinct milestone.

Pin Aeneas release nightly-2026.12.11-0a8562f, source
0a8562fa5bf989a4ecfd7d89af51f6b70509142b, with its Charon pin
3f69bd9f4c823f77943875ae377a43b7e2c3117a. Charon uses nightly-2026-11-25;
the Lean backend uses Lean 4.36.0. Keep this extraction toolchain separate from the
Rust 1.85.1 application toolchain. Edition compatibility is an observed experiment,
not an inference from language version numbers.

The runner downloads the upstream packaged tools with the published SHA-256
checked before extraction. Upstream binaries, Rust frontend semantics, Charon,
Aeneas translation, backend models and Lean remain trusted components. Archive
integrity does not establish a reproducible build or verified compiler. No arbitrary
submitted program is accepted by this research workflow. Repository permissions
are read-only and checkout credentials are not persisted.

Retain tool versions, input hashes, LLBC, generated Lean, diagnostics and scoped
result as GitHub artifacts for 30 days. Do not download toolchains or generated
archives to the coordinator. Unsupported constructs and translation failures remain
failures, never substituted with a hand-written model labelled as extracted code.

References: [pinned Aeneas README](https://github.com/AeneasVerif/aeneas/blob/0a8562fa5bf989a4ecfd7d89af51f6b70509142b/README.md),
[release](https://github.com/AeneasVerif/aeneas/releases/tag/nightly-2026.12.11-0a8562f),
[Charon toolchain](https://github.com/AeneasVerif/charon/blob/3f69bd9f4c823f77943875ae377a43b7e2c3117a/rust-toolchain).

The workflow now also attempts properties against the generated function, checks
its axiom inventory, and requires rejection of a newly translated incorrect Rust
implementation. The same source participates in stable-toolchain property tests.
See [qualification scope](QUALIFICATION.md) for the exact distinctions and linked
candidate results; the experiment remains separate from release acceptance.

The [supplementary tool evaluation](../../docs/research/supplementary-verification.md)
reviews potential Verus, Kani and Creusot roles. It is documentation research, not
an executed tool qualification or adoption decision.
