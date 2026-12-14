# Registration intake and review API

Status: implementation contract; public managed deployment is not implied.
Unimatrix owns a standalone registration resource and Go SDK. The same JSON schema
is available to website consumers. Abakuc's managed capability/tenant gateway is a
separate deployment adapter: this service must not infer an Abakuc identity or grant
from a key, GitHub label, account cookie or caller assertion.

## Authority and claims

Registration proposes discovery metadata. It executes no proof, fetches no URL,
creates no public catalogue entry and grants no publication authority. Submissions,
status and review notes are private to their submitter and configured reviewers.
Existing publication intent, closure review and registry policy remain mandatory
for POST /packages. Review outcomes are pending, needs_changes, declined or
ready_for_catalogue_review; none means mathematically verified or approved to publish.

A separately installed registration policy names the registry, validity interval,
submitter and reviewer Ed25519 keys. Policy keys are explicit local trust roots;
they do not establish real-world operator independence. Every request is DSSE-signed
with a registration-only payload type, registry binding, operation, target and a
bounded validity window. Select the allowed key from current policy before checking
the signature. Rotation/removal takes effect on every call, including retries.
No ambient credentials or LLM authority. Read requests are authenticated too.

## Resources and transitions

GET /registrations/schema serves a public JSON schema, not a submission index.
POST /registrations submits a signed proposal and returns its immutable ID.
POST /registrations/{id}/query returns the private record to its owner or a reviewer.
POST /registrations/{id}/revisions creates a new immutable proposal, linked to its
predecessor, by the original owner. A correction resets review; it never inherits
approval or changes the old proposal. The predecessor records its successor.
POST /registrations/{id}/reviews appends an exact-ID reviewer decision with an
expected review sequence. Superseded proposals and stale sequences are refused.
The reviewer may not review their own proposal. Reviewer separation is by key,
not a claim of independent organisations. Retry of the identical accepted request
is idempotent; different concurrent reviews cannot overwrite each other silently.

A validated proposal includes kind, name, purpose, typed package ID, optional parent
package, public source references, evidence methods, assumptions/limits, reproduction,
licence expression, attribution and optional public project-run references. These
are self-reported metadata, not verified results. Publication rights are asserted
explicitly, never derived from accessibility. Preserve upstream licence text.
Schema checking cannot establish that submitted text contains no secrets; clients
must obtain disclosure authority before submitting. The SDK never submits implicitly.

Identity is SHA-256 over unambiguous domain-separated canonical typed JSON including
the authenticated submitter and predecessor. Unknown/duplicate fields, unsupported
schemas, oversized text, unsupported IDs and malformed policy are rejected. Canonical
field order is defined by the versioned typed representation; not arbitrary JSON/JCS.
UTF-8 text is preserved, with no Unicode normalization. No numeric floats are admitted.

## Storage and failure

Registration is opt-in, disabled without local policy activation. It reuses the
registry's owner-only storage, exclusive lock, bounded worker/connections and
fsync/atomic replacement discipline. Private intake is outside committed public
packages and discovery. Persist at most 128 proposals, 16 reviews each and 4 MiB
of registration state. Each request is at most 64 KiB; each proposal at most 16 KiB.
Restart retains IDs, sequences and successors. A durable snapshot is replaced only
after all validation succeeds. Retained request identities bind idempotency to bytes.

Return structured errors: disabled/unavailable, unauthorised, invalid request,
stale review/superseded conflict and quota exhaustion. Set no-store on private
responses. Never log proposal text, signature payloads or secrets. API clients refuse
redirects, use explicit origins, bound response sizes and expose remote review as
remote information. A transport timeout has an unknown outcome; retry the same
signed request, do not fabricate a new proposal.

## Qualification and scope

Allium admission, review and visibility invariants use authenticated facts as
adapter assumptions. The protected pinned Bend checker and guard-removal controls
must pass; finite proofs do not establish cryptographic security, storage safety,
HTTP authentication or Rust refinement. Implementation and HTTP/SDK conformance
must cover wrong key/role/registry/operation/ID, expired and revoked requests,
private reads, immutable correction, stale/concurrent review, retries, restart,
quota, malformed/duplicate JSON, no public discovery and publication separation.

Dogfood with the freshly packaged snapshot-convergence proof after two native
replays, verify its bundle integrity offline, then register, query, correct and review it
through the Go SDK against the real local registry on a GitHub runner. This is a
same-operator integration demonstration; its model proof is the separate protected
Bend result. No fixture review or registration authorises public publication.

The first identity profile uses signing keys as owners, not tenant/account IDs.
Removing a key revokes future access; adding a replacement key does not inherit
old ownership. Reviewer access and operator retention remain available. Account
linking and ownership transfer require a separately qualified managed adapter.
A validated private stale .pending snapshot may be discarded on retry; it is
never promoted as committed state. Committed records remain authoritative.
