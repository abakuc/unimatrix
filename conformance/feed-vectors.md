# Feed byte fixtures for review

[JSON vectors](feed-vectors.json) for the [proposed feed](../specs/evidence-feed.md).
These are synthetic data. The signing seeds are 32 repeated bytes, decimal 67
for intent and 72 for log, publicly known and never usable for real trust.
Each record gives a raw public key in hex, the exact DSSE PAE in standard padded
base64, the expected typed object identity and the signed envelope. Decode the
payload verbatim. Use UTF-8 octet lengths, unsigned big-endian object framing
as in identity.go and strict Ed25519 verification. Do not trust a key from a
received document. Test drivers pin fixture keys separately.

The first leaf comes from retrieval.expected. The second is the package identity
of ASCII fixture-B. Policy and review identities use the words policy and review
respectively. These placeholders deliberately cannot satisfy complete publication.
The intent signature should verify, yet the packet must fail closed. Even with
complete inputs the interval excludes second 100.

For Go, TypeScript and Rust consumers, compare each original payload's identity
and PAE, then verify both proofs against first and second, using the second
leaf's exact ASCII bytes. Reject an added newline, reversed path roles, a
flipped signature byte or swapped signer. The fork is correctly signed and
incompatible with first at size one. Retain both and refuse cursor advancement.
No fixture claims independent cross-language execution.
