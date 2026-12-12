# Signed native reports

This increment authenticates a supplied native report; it never derives the
mathematical-admission model's checker fact from a signature. The five existing
Allium prerequisites and negative controls remain unchanged. Signed claims are
not fresh execution, operator independence, policy acceptance or implementation
verification. The signer is a separate command after checker execution; no signing
key is supplied to the worker or supervisor.

Adopt the DSSE 1.0.2 envelope and pre-authentication encoding with Ed25519. The
payload type is `application/vnd.unimatrix.native-lean-replay.v1+json`; payload bytes
are the exact retained native report, not a reserialized JSON projection. Parse the
envelope once and return the very bytes whose signature was checked. Accept standard
and URL-safe base64, with or without padding. Ignore extension fields as required
by DSSE; reject duplicate recognized fields and malformed required fields. The
optional keyid is only an unauthenticated hint and grants no identity authority.

Bounds: 128 KiB envelope, 64 KiB decoded report, 16 signatures, 256-byte keyid.
No batch verification or relaxed/legacy curve checks. Verify each signature against
an explicitly selected Ed25519 public key using strict verification. Malformed
encodings fail; well-formed signatures that do not match may be skipped. Multiple
signatures from one key still establish only that key's signature, never an
independent-operator threshold. Reject weak public keys and unsupported payload types.

The native report must have schema `unimatrix.native-lean-replay.v1` and its exact
seven expected identifiers must match the independently selected request. Other
report fields remain signed claims, not locally verified facts. Missing/duplicate
binding fields and any subject, statement, proof, policy, configuration, dependency
or toolchain substitution fail. The private signature-checked type is constructed
only by signature and binding verification, with no deserialization shortcut.

`sign-report REPORT --request REQUEST --key SEED_FILE --output NEW_ENVELOPE`
validates schema/binding and signs the exact bytes as an explicit endorsement by the
key holder. It does not claim that this process performed the reported execution.
The raw seed file is exactly 32 bytes and must be a non-symlink, single-link regular
file owned by the current Unix user with no group/other permission bits. Read it
with no-follow semantics and zeroize transient buffers using established tooling.
Never print secret key material. Output creation must not clobber an existing file.

`verify-report ENVELOPE --request REQUEST --public-key PUBLIC_KEY_FILE` verifies
signature and binding only. The public key file is exactly 32 raw Ed25519 bytes;
key control does not establish a person's identity or operator independence.
Success reports provenance_signature=passed and all mathematical/specification/
implementation/empirical dimensions as not evaluated, with execution not performed.
The returned report digest binds the authenticated bytes. No claim of freshness,
revocation checking or organisational trust is made by `verify-report`. The separate
[provenance policy evaluator](provenance-policy.md) accepts explicit operator mappings,
revocations and evaluation time. Expired/revoked keys cannot be accepted by a later acceptance layer
merely because this primitive still verifies their historical signatures.

Use ed25519-dalek 3.0.0 (MSRV 1.85), strict verification, default zeroization, and a
small isolated attestation crate. Qualify dependency licensing/advisories and native/
WASM compilation. Test an independent Go or Node Ed25519 implementation in both
directions, changed payload/type/signature/key, weak keys, wrong bindings, duplicate
fields, both base64 alphabets, ignored keyid/extensions, bounds and no-clobber.
Keys used in conformance are public test fixtures or ephemeral runner-only secrets;
never retain real signing keys in evidence artifacts.

This is the first signed-report primitive, not the complete node/operator identity,
revocation, trust-policy or in-toto predicate milestone. See ADR 0004 for the format
evaluation and compatibility boundary.

The finite contract is `allium/report-provenance.allium`: provenance requires
signature and exact binding, and never admits mathematics. Both prerequisite
guard-removal controls must fail Bend checking. Cryptographic and parser
implementation conformance remain separate from this abstract model.
