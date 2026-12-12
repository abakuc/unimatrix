# Independent local signing identity

`node init --directory NEW_DIRECTORY` creates a local Ed25519 signing identity
without an account or network call. It does not start a service, register a node,
establish operator independence, publish a public key or grant acceptance authority.
The existing report signer remains a separate explicit command; checker workers
never receive this key.

Initial adapter: Linux, trusted operator-controlled parent directory and OS entropy.
Read exactly 32 seed bytes from the operating system's `/dev/urandom`; use the
existing ed25519-dalek implementation to derive the public key. Zeroize transient
secret buffers. Do not invent a random generator or log/return private seed bytes.
The OS entropy source and cryptographic dependency remain trust assumptions.

Create the new directory exclusively with mode 0700 and seed/public-key/identity
files exclusively with mode 0600. Synchronize files and the directory before
reporting completion. Never overwrite an existing directory or file. Interrupted
creation may leave an incomplete private directory; it must not be reported as
successful and is not automatically deleted. No recovery, rotation or revocation
procedure is implied by this initial command.

Files: `signing-seed` is the 32-byte raw seed accepted by `sign-report`; `public-key`
is the 32-byte public key accepted by `verify-report`; `identity.json` contains only
schema, algorithm and `ed25519:sha256:<public-key-digest>` fingerprint. The fingerprint
is a key identity, not a legal person, organisation or independent operator. Stored
metadata alone must never become a trusted signature-checked state.

The output reports local identity creation and public fingerprint, with execution
not performed, services not started and operator independence not established.
Unsupported platforms return 3, I/O failures return 4. Existing paths remain intact.
Users may export the public key explicitly and select it independently for signature
verification. Public key distribution, signed delegation and trust policies are
separate protocol increments.

The finite identity-admission projection requires entropy, private-boundary and
key-binding facts. Its three guard-removal controls do not prove OS randomness,
cryptography, filesystem isolation or Rust implementation correctness. Real CLI
conformance must check private permissions, no-clobber, independent public-key
derivation and report signing/verification using generated identities. A sample of
distinct keys is not a statistical proof of randomness.
