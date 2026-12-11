# Security status

This repository has no supported release or hosted verification service. Its
experimental native adapter accepts exported proof data under the explicit local
operator trust and isolation contract in specs/native-lean-replay.md. It executes
no submitted source or build configuration. Public submissions remain disabled
by absence of any service implementation. Qualified finite fixtures do not prove
absence of parser, kernel or sandbox vulnerabilities.

For sensitive findings, use an established private channel to an Abakuc repository
maintainer. A dedicated reporting address or GitHub private reporting capability
has not been verified; do not put credentials, proprietary proofs or exploit data
in public issues. Establish and test that channel before a public release.

The [threat model](docs/security/threat-model.md) defines the proposed trust boundaries.
Dependency review, cargo-deny, cargo-audit, parser fuzzing, sandbox escape controls,
signed releases and independently reproduced artifacts are release work, not
capabilities established by this document.
