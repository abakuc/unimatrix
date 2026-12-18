# Unimatrix: agent notes

These notes are for agents and contributors working in this repository. Abakuc maintainers also follow the shared Abakuc agent rules and glossary, which are kept in a private repository. The rules that matter for this public repository are repeated below.

## This repository

Unimatrix holds portable, independently verifiable engineering knowledge, delivered as knowledge packages, a catalogue and the verifier. Rust and the MIT licence are owner decisions. There is no mandatory Abakuc runtime dependency. A distributed proof network is a direction, not a service that exists today.

## Commands

- `cargo build --release --locked` with the pinned toolchain. Run tests with `cargo test --locked`.
- Qualification, builds, tool installation and large evidence generation run on GitHub-hosted runners. The local machine only coordinates: query run status, compact logs and artifact metadata, and don't download artifact archives automatically.

## Rules

- Keep deterministic decisions apart from I/O and checker execution. No first-party `unsafe` Rust unless an explicitly reviewed exception exists.
- Change specifications, initial valuations, negative controls and conformance obligations together. Use the pinned Abakuc proof gate, and never change a gate to turn an unsupported platform or missing evidence into success.
- Full evidence stays outside Git with input and tool digests. Keep parser checks, finite proofs, implementation tests, implementation proofs and independent reproduction apart.
- Changes to evaluators and authority are explicit proposals. Publication and deployment need their own authority; a mathematical result grants neither.
- Never claim that a received or deserialised verification status was reproduced locally.
- Follow the shared Abakuc procedure at the protected workflow revision. Shared lifecycle pins belong in `contracts.lock.json`.
- Preserve existing local evidence until its retention and removal are explicitly reconciled. Don't copy private implementation code from another organisation.
- Don't add AI-assistant attribution trailers or footers to commits or pull requests.
