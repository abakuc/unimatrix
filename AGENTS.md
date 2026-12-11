# Unimatrix development

Read README.md, owning specs and proofs/README.md before changing behaviour.
Use the shared procedure in abakuc/docs at the protected workflow revision; shared
lifecycle pins belong in contracts.lock.json. Do not copy private implementation
code from another organisation. Preserve existing work.

Rust and MIT are user decisions. No mandatory Abakuc runtime dependency. Keep
deterministic decisions apart from I/O and checker execution. Forbid first-party
unsafe Rust unless an explicitly reviewed exception is established.

Change specifications, initial valuations, negative controls and conformance
obligations together. Use the pinned Abakuc proof gate; never change a gate to
turn an unsupported platform or missing evidence into success. Full evidence
stays outside Git with input and tool digests. Distinguish parser checks, finite
proofs, implementation tests, implementation proofs and independent reproduction.

Changes to evaluators and authority are explicit proposals. Publication and
deployment need their applicable authority; a mathematical result grants neither.
Do not claim a received or deserialised verification status was locally reproduced.

The local machine is a coordinator. Run qualification, builds, tool installation
and large evidence generation on GitHub-hosted runners. Query run status, compact
result logs and artifact metadata; do not automatically download artifact archives.
Retrieve bounded diagnostic excerpts only when needed. Preserve existing local
evidence until its retention and removal have been explicitly reconciled.
