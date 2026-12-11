# Security status

This repository contains an initial design and contract candidate. It is not an
operational verification service and has no supported release. Do not use it to
execute submitted proofs. Public submissions remain disabled by absence of any
service implementation.

For sensitive findings, use an established private channel to an Abakuc repository
maintainer. A dedicated reporting address or GitHub private reporting capability
has not been verified; do not put credentials, proprietary proofs or exploit data
in public issues. Establish and test that channel before a public release.

The [threat model](docs/security/threat-model.md) defines the proposed trust boundaries.
Dependency review, cargo-deny, cargo-audit, parser fuzzing, sandbox escape controls,
signed releases and independently reproduced artifacts are release work, not
capabilities established by this document.
