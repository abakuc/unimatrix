# DSSE for native report signatures

Status: implementation decision, subject to exact-candidate qualification.

Use the existing DSSE envelope rather than inventing a signing envelope. Ed25519
matches the existing Abakuc signing primitive, while independent public keys require
no Abakuc identity account. The existing organisation signing service has a different
tenant/authority contract and is not made a mandatory runtime dependency. No private
service implementation is copied or changed.

Evaluate in-toto Statement v1 for subsequent portable verification predicates. Its
standard subject digest describes artifact bytes; Unimatrix's typed package identity
hashes a domain-framed canonical object, not raw bundle bytes. Do not label that
digest as an ordinary hash of an arbitrary transport bundle. A qualified mapping
must distinguish package identity, report artifact identity and transport identity.
For this first increment, DSSE signs the existing native report directly under its
specific media type. This avoids an ambiguous in-toto subject mapping and changes
no native report identity. Future predicate support will use a separately identified
payload type; current consumers must reject unsupported types rather than reinterpret
them. No blanket in-toto conformance is claimed.

DSSE authenticates bytes and payload type. Signature validity cannot prove the truth
of a supplied report, freshness, revocation status or operator independence. Signing
is an explicit key-holder endorsement in a separate process after replay, not a
privileged service that signs caller-provided success flags. The verifier returns
only a private signature-and-binding-checked value and preserves the signed bytes.

Use ed25519-dalek's strict verifier, with no legacy/hazmat/batch features. Its curve
implementation and platform acceleration are part of the cryptographic TCB; first-
party crates remain unsafe-free. Keep crypto dependencies isolated from the package
integrity core. Dependency locks, advisory/licence checks and independent vectors
are mandatory evidence, not proof of the cryptographic assumptions.

References: [DSSE protocol 1.0.2](https://github.com/dsse-lf/dsse/blob/master/protocol.md),
[envelope](https://github.com/dsse-lf/dsse/blob/master/envelope.md),
[in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md),
[ed25519-dalek 3.0.0](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/).
