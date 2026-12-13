# Standalone public registry delivery

Status: implementation contract under development, not a deployed capability.

A standalone registry hosts only explicitly authorised public knowledge. It needs
no Abakuc account. Its configured operator selects cryptographic publisher keys,
licensing policy, storage quotas and retained policy history. These are trust roots,
not identities inferred from a submitted envelope. Managed tenancy remains a
separate adapter and must not be bypassed by this standalone public service.

## Exact publication intent

A publisher signs a dedicated DSSE publication intent containing the exact package,
canonical disclosure review EvidenceId, registry identity, policy identity, validity
window and an explicit redistribution-rights assertion. The signature is neither
a mathematical proof nor automatic legal evidence. An approved publisher remains
responsible for truthful disclosure and rights assertions. The registry verifies:

1. Complete bounded bundle integrity against the selected package identity.
2. Exact review coverage including every ancestor/dependency; no restricted or
   unreviewed record can pass.
3. The signed intent's package/review/registry/policy bindings and current validity.
4. The independently configured publisher key, grant window and revocation state.
5. Every embedded package's nonempty licence expression and attribution against
   the operator's explicitly approved expression set. Unsupported/uncertain licence
   compatibility is rejected for review, never inferred from public accessibility.

Time and policy are explicit inputs to the deterministic authorization function.
Only that function constructs PublicationReady; received or persisted booleans do
not. A changed package, review, destination or policy needs a new signed intent.
Retries of the same complete packet are idempotent. Revocation must be rechecked
before committing a mutation, including retries; worker results confer no authority.

## Runtime and persistence

The native reference server uses a separate runtime crate; deterministic crates
remain independent of HTTP, filesystems, clocks and async execution. Evaluate
pinned Axum/Tokio with application Rust 1.85.1 and minimal features. No proof source,
build script, artifact executable or LLM instruction is executed by the registry.
Bind loopback by default. Public deployment requires TLS at an independently
configured ingress and qualified limits. No ambient cloud signing credentials.

Persist immutable complete bundles and original signed publication records with
content identities. Use bounded staging, durable writes and atomic commit; concurrent
same-ID publications cannot replace bytes or expose partial files. Enforce one
writer authority and quotas. Private staging, review packets and policy metadata
must not appear in the public object namespace. Rebuild public indexes from valid
committed records, not database IDs or cached qualification booleans.

Retain the exact historical policy needed to revalidate an original record, anchored
in operator-approved policy identities. A disk file declaring its own policy trusted
is insufficient. Current revocation affects future decisions without rewriting old
records. Historical authorisation does not establish a secure timestamp or force
perpetual hosting; explicit operator removal/retention policy controls serving.
Avoid automatic deletion of failed staging evidence; recovery must distinguish
uncommitted data from an immutable committed publication.

## Protocol surface

Versionless endpoints use explicit schema/media types and capability declarations.
GET /capabilities describes limits and supported operations. GET /packages/{id}
returns a bounded portable bundle without mandatory Abakuc authentication. Retrieval
revalidates identity and committed state. It does not return a universal verified
status. POST /packages accepts the signed publication packet under explicit limits;
no redirect or authentication cookie can grant publication authority. Discovery
returns only committed public metadata, with immutable IDs and scoped claims.

Reject malformed/duplicate fields, unsupported algorithms/media types, wrong subject,
wrong registry/policy, invalid signatures, missing dependencies, restricted reviews,
unsupported licences, expired/revoked publishers and quota exhaustion distinctly.
Bound body size, connection concurrency, execution duration and response size.
Do not expose raw internal paths, secrets or private identifiers in errors/telemetry.

Qualification requires complete create/retrieve/fork/publish/retry/restart flows,
independent signature vectors, wrong bindings, restricted ancestors, invalid rights
claims, stale authority, concurrent duplicates, interrupted staging, quota exhaustion,
malformed HTTP and unauthorised access. Exact Allium/Bend models and removed-guard
controls accompany the implementation. A localhost rig does not qualify internet
TLS/ingress, cross-tenant enterprise security or independent operators.

## Initial deterministic authorization profile

The publication policy is strict bounded JSON (64 KiB), with schema
unimatrix.publication-policy.v1, registry (`registry:<64 lowerhex>`), validity window,
uniquely key-sorted publisher grants (at most 64), and uniquely sorted approved SPDX
expression strings (at most 64, at most 4096 bytes each). SPDX parsing checks syntax;
matching an operator-approved expression is not a legal compatibility proof. Grants
have a validated ed25519 key, inclusive valid_from/exclusive valid_until and a typed
active or revoked status; revoked includes effective_at. Policy identity uses the
existing PolicyId domain over its fixed canonical profile.

The signed intent profile (at most 64 KiB) contains expires_at, not_before, package,
policy, registry, review, rights and schema in that order. rights must be the explicit
redistribution_permitted assertion; schema is unimatrix.publication-intent.v1. Its
validity window is inclusive/exclusive. DSSE payload type is
application/vnd.unimatrix.publication-intent.v1+json. Canonical signed bytes are
required. Key hints never select a trusted publisher. Intent identity is an EvidenceId.
All document fields are required; malformed/duplicate/unknown fields fail.

Axum 0.8.8 (upstream workspace MSRV 1.78), Tokio 1.49.0 (MSRV 1.71) and spdx 0.10.8
(MSRV 1.65) are proposed exact pins, subject to remote Rust 1.85.1, dependency and
licence qualification. HTTP/runtime dependencies must remain outside core/attestation;
only the deterministic SPDX expression parser belongs to policy evaluation.

## Local preparation commands

`publication policy POLICY_JSON` validates and reports the canonical policy ID.
`publication sign INTENT_JSON --key SEED_FILE --output NEW_ENVELOPE` signs the
explicit rights assertion using the existing private Linux seed and no-clobber output
controls. It does not assess rights, publish, or check the associated bundle.
`publication check --offline BUNDLE --expect PACKAGE_ID --review REVIEW_JSON
--intent ENVELOPE --public-key KEY_FILE --policy POLICY_JSON --at UNIX_SECONDS`
checks the complete packet against explicit caller-selected trust and time inputs.
The raw public key is 32 bytes. Passing preflight is never a persisted authorisation
token: the destination must recheck its own current authority before commit.
These commands execute no network operation or checker. Malformed or rejected
packets exit 2, unsupported signing platforms 3, I/O failures 4.

## Filesystem reference service profile

The first runtime uses a private Linux filesystem store, not a new database schema.
It pins fs2 0.4.3 for advisory interprocess locks and Axum/Hyper HTTP/1 with Tokio.
The operator controls the store and its quiescent ancestors; host/root compromise
and non-cooperating writers are outside this boundary. Private config.json is an
operator trust configuration, never a remote packet. It anchors a current policy
and up to 64 retained policy IDs. Policy files must match these identities and the
configured registry. Local `policy activate` holds the same data lock as publication,
so current policy changes and commits serialize. Only the host operator can activate.

POST /packages requires application/json and a strict unimatrix.publication-packet.v1
object: bundle, intent and review are canonical padded base64 strings; package is a
typed PackageId; publisher is ed25519:<lowerhex>. The body is at most 24 MiB. Existing
bundle/review/envelope limits apply after decoding. Original packet and evaluated_at
are retained privately in a bounded immutable record. Retrieval revalidates that
record against an explicitly retained historical policy; evaluated_at is a host
receipt, not an authenticated timestamp or a claim of present endorsement.

Publication holds a nonblocking exclusive data lock, checks current authority even
on retries, checks quota/count, writes a new private staging directory, fsyncs its
record and directory, atomically renames into the public committed namespace and
fsyncs both parent directories. An interrupted request may have committed before
its response: retry the same immutable package ID. Existing commits are never
replaced. Failed staging remains private and counts toward quotas. A staged record
alone cannot be retrieved. Recovery requires operator inspection, never automatic
promotion of abandoned staging. Power-loss durability depends on host filesystem
and fsync semantics; simulated interruption is not physical power-loss qualification.

The initial store supports at most 128 packages, 16 abandoned staging entries and
64 GiB of logical record bytes (the configured quota may be lower). Filesystem block,
metadata and journal overhead require an external disk quota. GET /discovery returns
at most 16 validated IDs per request, with an optional exclusive `after` PackageId.
GET /packages/{id} returns only the bundle, not review packets, keys or internal paths.
One server holds server.lock for its lifetime. Each accepted connection has a
30-second lifetime, at most 32 KiB HTTP header buffer, no keepalive and bounded
concurrency (16 connections, 4 blocking operations). A blocking permit remains held
until the operation finishes even if its client disconnects. Queue saturation fails
closed. There is no public proof-execution endpoint and no ambient signing identity.
