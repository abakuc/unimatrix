# Standalone 0.1 release contract

The 0.1 release line delivers portable knowledge packages and standalone verification.
It is a scoped release of the local foundation, not completion of the original network
mandate and not a 1.0 stability claim. The GitHub release listing determines which
versions are actually published; this document cannot establish qualification itself.

## Supported interfaces

| Surface | 0.1 commitment | Authoritative contract |
|---|---|---|
| Object identities and canonical package manifests | Preserve existing typed SHA-256 identities and canonical bytes | specs/package-integrity.md; docs/adr/0002-package-profile.md |
| Portable bundles | Read transport profiles 1 and 2 without changing package identity, closure or licensing | specs/package-integrity.md; docs/adr/0003-proof-term-bundle-profile.md |
| Local CLI | Preserve documented arguments and meanings for id, pack, inspect, verify, prepare-check, check-toolchain, verify-lean, fork, evidence add, lineage, store init, pin, pull and export | README.md and the owning specs |
| Signature and release validation | Preserve existing envelope payload domains and strict signed representations; require caller-selected trust roots and subjects | specs/report-signatures.md; specs/release-delivery.md |
| CLI results | Preserve documented JSON fields, dimension meanings and exit classifications for supported operations; consumers may ignore additional unsigned diagnostic fields | Owning specs; specs/native-lean-replay.md |
| Go transport adapter | Preserve ParsePackageID, NewClient, Close, FetchBundle and copied UntrustedBundle bytes; retrieval is never verification | specs/go-client.md; clients/go/README.md |
| Browser cryptographic verification | Preserve the documented JSON operation boundary and existing native/WASM conformance vectors | specs/portable-verification.md; conformance/portable-vectors.mjs |

Rust crate source APIs and generated wasm-bindgen JavaScript internals are experimental;
pin exact source/artifact identities when embedding them. The documented portable JSON
boundary, rather than generated binding internals, is the interoperability contract.
The Go module is available by source revision; a root release tag does not imply a
separately published Go module version or a package on crates.io.

The HTTP registry, publication authority adapter, persistent queues, witness/log stores,
selected mirroring and associated administration commands remain experimental reference
capabilities. Their current contracts and controls remain mandatory, but their operational
APIs and on-disk state are not included in the 0.1 patch compatibility commitment.
Do not use them as an enterprise multi-tenant authority or public hostile-code service.

## Evolution and migration

Within 0.1.x, patches preserve the supported valid input forms, identity semantics,
required result fields, exit meanings and existing command arguments. Optional unsigned
diagnostics may be added; signed/canonical schemas cannot gain fields silently. Unknown
algorithms, profiles and schemas continue to fail explicitly rather than downgrade.
A security fix may reject inputs that violated the existing specification but were
incorrectly accepted. Document such a correction and recovery guidance in release notes.

An incompatible supported-interface change requires a new minor line while below 1.0,
an explicit migration document and new conformance vectors. It must not rewrite retained
packages, signatures or publication history. New formats receive explicit schema/profile
identifiers. Preserve old readers where safe; otherwise return an explicit unsupported
classification and explain how to use a retained verifier. Old valid signatures can still
be checked with their selected historical keys; current revocation/acceptance policy is
a separate decision, not permission to rewrite cryptographic history.

Experimental storage upgrades must export intact portable bundles before migration,
restore into a new directory and revalidate before use. Do not upgrade private stores in
place without a separately qualified migration. Future 1.0 admission requires consumer
experience and an explicit public-API review, not merely removal of a prerelease suffix.

## Qualified platform and assurance

Native mathematical replay is qualified on Ubuntu 22.04 x86-64 with the separately
retained pinned Lean 4.36.0 installation, approved Bubblewrap executable, systemd/cgroup-v2,
non-root execution and the operator-controlled prerequisites in specs/native-lean-replay.md.
Native releases enforce a maximum required GLIBC symbol version of 2.35. This does not
qualify every Linux distribution, macOS, Windows, reboot recovery or a compromised host.
Browser verification is cryptographic verification, not Lean execution.

The finite Bend models assume validated adapter facts. They do not prove the Rust
implementation, SHA-256, OS isolation or physical storage durability. The Aeneas ledger
pilot is separately scoped implementation evidence, not production-core refinement.
Bounded fuzzing and boundary tests are evidence with finite coverage, not proof of absence
of parser defects. Independently operated reproduction has not yet been established.

## Release acceptance

An RC requires all existing exact-source qualification, original protected Bend receipt,
negative controls, dependency/security checks, repeat native build comparison and signed
asset validation. The checker workflow additionally runs the current CLI against retained
alpha.4 signatures, bundles and exact proof requests, including wrong-source and modified-
artifact rejection. It performs fresh offline mathematical replay of both historical proofs.
The baseline is e207fd30a055c9387427ff73bda59025f8456e9e / 0.1.0-alpha.4; unavailable
baseline assets fail this qualification, rather than silently skipping compatibility.

Final 0.1.0 additionally requires the original successful public RC consumer run from
the exact same source. It must show anonymous retrieval, fresh offline checks and confirmed
cleanup. Compare all RC payload assets to the final candidate before signing: only release
version/envelope and qualification metadata may differ. No bug fix may be slipped between
RC and final; changed code or payloads require another RC and fresh consumer evidence.
Final public files receive a further consumer replay after publication. Preserve failures.

This process does not require completion of federation, managed hosting, Vinculum/Holodeck/
Katagami integration, enterprise isolation, checker diversity or general refinement research.
Those remain separately qualified roadmap milestones. Passing this scoped release process
must never be described as completing the wider mandate.

Registration intake is an additive experimental standalone interface, with explicit
`unimatrix.registration-request.v1` and `unimatrix.registration-view.v1` schemas.
It is disabled until a separate operator policy is installed. Existing bundle
identities, signatures and Go `FetchBundle` behavior remain unchanged. Registry
review status is not mathematical verification or permission to publish. See
[registration API](registration-api.md) for key ownership and deployment limits.
