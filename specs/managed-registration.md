# Managed registration adapter

This profile reuses registration proposal validation and the exact same lifecycle
reducer as the standalone signed API. A private managed gateway supplies a current
authenticated tenant, user and role. These facts are adapter obligations, never
fields accepted from a public request. Member admission permits submit/query/revise;
current tenant owners/admins may review other users' exact proposals. This is a
workspace review, not Abakuc catalogue acceptance or publication authority.

Managed records explicitly identify gateway-authenticated provenance. They do not
contain or claim a contributor signature. Signed and managed persisted profiles
cannot be interchanged. Managed identity includes a domain-separated tenant identity
and the authenticated user. A different tenant, user or correction has a different
identity. Current membership is rechecked on every operation, including reads and
retries. Removal denies access without rewriting retained records.

The existing admission, review and visibility Allium projections apply unchanged.
Their external authority/binding/currentness facts must be derived by the gateway.
The existing eleven negative controls remain mandatory. They do not establish JWT,
session, CSRF, Durable Object persistence, web presentation or Rust refinement.

The portable trusted-adapter entry point accepts bounded state and an authenticated
actor only inside a private runtime. It returns a new state and a separately scoped
view; only an atomic successful storage transaction commits the state. A browser
may execute the pure function locally but cannot commit authoritative service state.
No URL is fetched, proof executed, object published or public catalogue changed.
Limits and immutable correction/review semantics are those of registration-api.md.

Qualification must cover native/Wasm equivalence, cross-profile/tenant refusal,
revocation, self-review, malformed state, privacy, concurrency and storage restart.
The production adapter additionally needs session/CSRF and capability token checks,
real workerd storage and browser tests, exact build pins and post-deploy smoke.
