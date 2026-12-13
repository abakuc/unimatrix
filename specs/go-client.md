# Optional Go retrieval adapter

Candidate SDK for existing-language consumers such as Vinculum. This is not a
Vinculum runtime migration or an approval to consume retrieved instructions.

ParsePackageID validates only the typed package identifier grammar. FetchBundle
accepts an independently selected ID and operator-selected URL and returns explicitly
UntrustedBundle bytes. It deliberately does not duplicate Rust canonicalisation,
cryptography, package validation or mathematical verification. Even HTTP 200 with
wrong or malformed content remains untrusted. Consumers must run the existing CLI
integrity and exact checker-input binding before reuse, and native replay when
mathematics is required. A nil/zero client or identifier fails before network access.

Follow the native retrieval target restrictions: explicit absolute HTTPS, no user
info/query/fragment, no ambient proxy/cookies/credentials/redirects/compression, and
an opt-in literal-loopback HTTP mode for local conformance. Use system TLS roots,
5-second connection/TLS bounds, 15-second total budget, 16-KiB response headers,
16-MiB body limit, four active connections per host and bounded idle connections.
Return stable errors without remote diagnostics or URL disclosure. Context cancellation
is an interrupted/timeout retrieval, never mathematical invalidity. Close releases
idle transport resources. No filesystem writes, publication or execution are exposed.

Package identity is a private-field Go type with validated construction; its zero
value is rechecked at use. UntrustedBundle exposes copied bytes and the caller's
expected ID, never a qualified-state constructor or a server verification verdict.
The SDK has no external Go dependencies and uses the repository MIT licence.

Qualification covers identifier errors, target rejection before network access,
ambient proxy exclusion, missing/failed/redirected responses, wrong/duplicate media
headers, compression, declared and streamed byte limits, interrupted/truncated bodies,
cancellation and preservation of untrusted classification. A separate explicit test retrieves the pinned public fixture
over platform-root HTTPS and compares its bytes; loopback controls alone do not
qualify public TLS operation. The core's existing independent Go framing vectors
remain conformance evidence; this SDK adds no alternative canonical encoder.
The finite projection covers target/bounds before retrieval and retention of untrusted
status. It does not establish Go/runtime, TLS, DNS, host or consumer correctness.
