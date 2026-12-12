# ADR 0002: Bounded portable package profile

Status: first implementation contract. Rust/MIT and the already checked local
verification admission model remain unchanged. This profile implements integrity;
it cannot construct a mathematical verification result.

Use a deliberately restricted RFC 8785-compatible JSON schema for manifests:
fixed ASCII property names, strings, arrays and fixed nested records only. There
are no arbitrary maps, numbers, booleans, optional fields or nulls. Keys are emitted
in lexicographic order, strings retain their Unicode scalar values without
normalisation, and control characters use JSON escaping. Reject duplicate and
unknown fields before hashing. Validate UTF-8 and reject invalid surrogate escapes.
Wire decoding requires byte-for-byte canonical representation. Human-authored JSON
may be normalised only through the explicit package creation operation.

This constrained profile avoids introducing a general JCS implementation or relying
on ordinary Serde output for arbitrary JSON. Static field order is part of the
protocol and native/independent Go vectors check it. Full JCS numeric handling and
arbitrary extension maps require a new profile and conformance vectors, not a
silent expansion. Existing Abakuc identifiers are unaffected.

Object identity is SHA-256 of:

```
ASCII("unimatrix\0v1\0") || u16be(kind_bytes.len) || ASCII(kind)
    || u64be(payload.len) || payload
```

An identifier is `umx:1:<kind>:sha256:<64 lowercase hexadecimal digits>`.
Kinds are explicit and unknown algorithms/types/versions fail. This framing binds
type and length; it does not prove collision resistance. Use an established SHA-256
implementation. Strong Rust wrappers distinguish package, statement, proof, subject,
specification, evidence, policy, toolchain, configuration and dependency identities.

The portable bundle is a bounded binary container, not an archive extractor. It
contains magic `UMXB\0\x01`, a u32be manifest length and canonical manifest bytes,
a u16be object count, then records sorted by identifier bytes. Each record contains
u16be identifier length, identifier UTF-8 bytes, u32be payload length and payload.
There are no filenames, executable flags, compression or trailing bytes. Package
identity is the manifest identity, independent of transport framing. Every record
must match its ID and the exact transitive dependency closure; unused records fail.

Limits: 16 MiB bundle, 64 KiB manifest, 1 MiB object, 256 records, 32 package ancestry
levels, 128 bytes per identifier and 4096 bytes per metadata string. Parse lengths
before slicing/allocation. All failures are fallible, without unsafe code or panics.
Filesystem paths belong exclusively to the CLI adapter.

The initial dependencies are pinned serde 1.0.228, serde_json 1.0.157 and sha2 0.10.9,
selected for Rust1.85.1 compatibility and a small established dependency graph.
Property tests use proptest 1.6.0. The remotely generated Cargo.lock, cargo-deny and
vulnerability checks are mandatory before accepting implementation. Third-party
licences retain their terms; no third-party source is copied here.

Remote run 48781568949 rejected the original serde_json 1.0.145 pin against
RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659. Upgrade rather than
adding advisory exceptions, even though the restricted manifest does not use
RawValue or boolean-key maps. Regenerate and review Cargo.lock on the runner.

Reference: https://www.rfc-editor.org/rfc/rfc8785.txt. This profile does not determine
SPDX compatibility, publication rights, semantic theorem identity or axiom safety.

The signed-checkpoint increment adds the `checkpoint` kind and `CheckpointId` using
the same framing. This is an additive type; old implementations reject it explicitly.
It changes no existing object identity or package manifest relationship. Checkpoint
validation and DSSE framing are specified separately in specs/signed-checkpoints.md.

Offline witness statements use the additive `attestation` kind and AttestationId.
The canonical statement payload, not its external DSSE signatures, determines identity.
