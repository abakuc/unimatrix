# Architecture and assurance boundaries

Unimatrix's current implementation is a local verification foundation. There is no
released network service. The open protocol identifies knowledge independently of
its storage location; it does not appoint Abakuc, a registry or a vote as an authority
on mathematical validity. This document distinguishes implemented boundaries from
future services. Consult [release readiness](release-readiness.md) and exact PR/run
receipts before interpreting a capability as qualified for a particular revision.

## Implemented components

| Component | Responsibility | Authority it does not confer |
|---|---|---|
| `crates/core` | Typed object identities, fixed-schema canonical manifests, bounded bundles, lineage, explicit checker-input binding, Merkle relationships and local log snapshots | Mathematical validity, storage availability or publication permission |
| `crates/attestation` | Strict DSSE/Ed25519 signatures, selected operator provenance, signed checkpoints and locally reproduced witness relationships | Truth of signed reports, real-world operator independence or global consistency |
| `apps/cli` | Explicit local I/O, private outputs, content-addressed retention, tool installation checks and supervised native proof replay | Hosted multi-tenant isolation, public publication or universal platform support |
| `crates/wasm` | Deterministic verification adapter shared by native and browser conformance | Browser mathematical proof checking, trusted delivery of the page or verifier |
| `verification/aeneas` | Selected Rust-to-Lean implementation experiment with a source mutation control | Production protocol refinement or arbitrary Rust verification |

The deterministic crates do not retrieve artifacts, inspect host clocks, select trust
roots or execute external checkers. Callers supply those environmental decisions.
The CLI requires explicit expected identities and tool selections where needed.
Qualified states have private construction paths; retained data is revalidated.
The protocol crates prohibit first-party unsafe Rust. Dependencies remain part of
their trusted computing bases and are audited separately.

## Local proof and evidence flow

```mermaid
flowchart TD
  Bytes[Untrusted portable bytes] --> Integrity[Bounded integrity validation]
  Expected[Independently selected statement and inputs] --> Bind[Exact input binding]
  Integrity --> Bind
  Bind --> Replay[Supervised native Lean replay]
  Replay --> Report[Scoped result and execution evidence]
  Report --> Sign[Separate explicit key-holder endorsement]
  Sign --> Signature[Signature and subject validation]
  Signature --> Policy[Explicit operator provenance policy]
```

The native adapter replays exported proof data with the approved official checker;
it does not execute submitted source/build scripts. The operator-controlled Linux
host, supervisor, kernel, selected installation and sandbox are trusted. Successful
replay establishes the selected theorem under its axiom policy. It does not establish
an Allium-to-theorem refinement or correctness of the declared software subject.
Generic checker nonacceptance can be inconclusive; resource and infrastructure
failures must not be relabelled as false mathematics.

Report signing and signature verification do not repeat replay. A policy threshold
counts explicitly assigned operators, not node keys. It establishes the configured
provenance condition only. Mathematical verification, specification mapping,
implementation binding and empirical reproduction remain separate dimensions.
Uploaded test claims remain submitted evidence until an appropriate independent
procedure actually reproduces them.

## Identity, history and preservation

Object identity uses the documented type-separated SHA-256 framing, not ordinary
JSON serialization, a Git commit or a database key. The fixed canonical manifest
profile is specified in [the package contract](../specs/package-integrity.md).
Signatures reference canonical payloads externally. Adding knowledge creates a new
identity; a fork cannot mutate its retained parent or inherit its verification.
Software MIT licensing does not relicense package dependencies or published knowledge.

Dependency/ancestry edges and publication history have different semantics. A local
history snapshot contains opaque ordered entries; it does not publish or validate
their claims. A checkpoint authenticates a root claim. Inclusion binds an entry to
that root. Consistency binds two roots. Offline witnessing additionally authenticates
both checkpoints against a selected prior anchor before signing or accepting the
relationship. None of these operations establishes mathematical truth.

Local retention and export preserve selected complete bundle closures, with retrieval
revalidation and no-clobber output. They are not guaranteed long-term availability.
Toolchains and trust roots must also be retained for offline mathematical checking.
Development artifacts expire after 30 days; a digest cannot replace missing bytes.

## Proposed runtime services and integrations

The following are architectural boundaries, not implemented services or deployed APIs:

| Boundary | Required design before implementation |
|---|---|
| Registry | Explicit publication/disclosure authority, licensed complete closure, bounded immutable storage, rebuildable indexes and idempotent operations |
| Verification node | Durable requests and retries, isolated workers without signing/publication authority, scoped results and conflict preservation |
| Persistent witness | Durable observed anchors, crash recovery, consistency validation and exchange of observations to detect split views |
| Federation/mirror | Capability negotiation, selective authorised closure retrieval, retention quotas, stable content IDs and independent logs |
| Enterprise verification | Private retrieval and evidence, tenant authorisation, controlled disclosure including metadata and predictable-digest risks |
| Ecosystem adapters | Existing producer, dashboard and infrastructure ownership retained; HTTP/CLI/packages before FFI; no mandatory account or commercial runtime dependency |

Managed infrastructure must remain optional. The standalone verifier cannot depend
on Cloudflare, GitHub, Vinculum, Holodeck, an LLM or an Abakuc signing authority.
Versionless routes, if introduced, still need explicit schema and capability
compatibility rules. No unrestricted peer-to-peer transport or global ordering is
required for initial registry federation.

Allium remains the behavioral contract and Bend the formal-model ecosystem. Lean is
its underlying checker technology, not another customer-facing product. Vinculum
remains the engineering harness; Holodeck, Katagami and Quark retain their existing
roles. Integration ownership changes must be explicit compatible proposals. Free
verification software does not promise unlimited managed compute or change billing.

See the [consumer integration plan](integration-plan.md) for explicit producer/UI
interfaces, preserved authority boundaries and the sequenced service backlog.

## Research and unresolved assurance

Independent mathematical checkers, production Rust refinement, general proof
composition/applicability, zero-knowledge disclosure and browser mathematical
verification remain research. Multiple runs of the same checker do not remove its
shared defects. Multiple keys on one operator's infrastructure do not establish
independent operators. An independently distributed browser verifier and trust roots
are needed to reduce dependence on the server that supplies the page.

The ledger demonstration and finite admission models deliberately expose these
limits. Their evidence cannot justify a universal verification badge, a production
ledger claim, or enabling public hostile-code execution.
