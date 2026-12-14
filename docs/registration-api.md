# Registration API and SDK

This opt-in standalone interface proposes catalogue knowledge. It is not a deployed
`abakuc.com` service, an Abakuc account API, a proof checker or a publisher. GitHub
issue registration remains an optional public/manual interface. API submissions
are private to their signing-key owner and the registry's configured reviewers.
Do not put private customer material in either interface without disclosure authority.

## Endpoint contract

All paths are versionless. Versioned JSON schemas and a dedicated DSSE payload type
identify protocol semantics. Mutations **and private reads** use signed POST requests;
there are no credentials or signature payloads in URL query parameters.

| Operation | Endpoint | Result |
|---|---|---|
| Describe form | `GET /registrations/schema` | JSON Schema with titles and descriptions |
| Submit | `POST /registrations` | Immutable proposal ID and pending review |
| Inspect | `POST /registrations/{id}/query` | Owner/reviewer-only status and history |
| Correct | `POST /registrations/{id}/revisions` | New ID, preserved predecessor, reset review |
| Review | `POST /registrations/{id}/reviews` | Exact-ID decision with expected sequence |

The SDK signs the exact registry, operation, subject and validity interval; the
server checks current policy on every call. A request lasts at most ten minutes.
Use the SDK's canonical path, including literal identifier colons; query parameters
and alternative routes do not inherit signature authority. Successful calls return
200 with `unimatrix.registration-view.v1`. Errors are bounded JSON codes: 400 for
malformed input, 403 for unauthorised requests/private unknown IDs, 409 for stale
reviews or superseded revisions, 413 for oversized bodies, 503 when disabled/busy,
and 507 for quota exhaustion. Private responses are `Cache-Control: no-store`.

Review states are `pending`, `needs_changes`, `declined`,
`ready_for_catalogue_review`, and `superseded`. None grants publication authority.
Every view retains `mathematical: not_evaluated` and `publication: not_performed`.
Those describe the registration service's work, not an evaluation of submitted
claims. Evidence methods and notes remain self-reported or reviewer-reported.

## Install local authority

Start from the registry setup in [native deployment](../deployments/native/README.md).
Install a separate operator-controlled registration policy:

```json
{
  "schema": "unimatrix.registration-policy.v1",
  "registry": "registry:<64 lowercase hexadecimal characters>",
  "valid_from": 1,
  "valid_until": 4102444800,
  "submitters": ["ed25519:<32-byte public key as lowercase hex>"],
  "reviewers": ["ed25519:<different reviewer public key as lowercase hex>"]
}
```

Replace placeholders with validated keys and the existing registry identity. Use
an appropriate validity interval. Key lists must be unique and lexicographically
sorted. Store signing keys in your own secret manager; never place seeds or private
keys in this policy, a repository, a GitHub issue or a URL. The API holds no signing
keys. A reviewer cannot review a proposal signed by that same key; different keys
do not prove different organisations.

```sh
unimatrix-registry registration-policy activate ./registry --policy ./registration-policy.json
unimatrix-registry serve ./registry --listen 127.0.0.1:8080
```

Activation is a local operator command, not a remotely writable policy endpoint.
Removing a key from policy revokes its corresponding role on the next call, including
retries and reads. A new key does not inherit an old key's ownership. Empty submitters
can stop new submissions while retaining reviewer access. Existing publication
policy and POST /packages remain unchanged. Public network deployment still requires
qualified TLS, ingress and abuse controls; the reference listener stays on loopback.

## Go SDK

Use `github.com/abakuc/unimatrix/clients/go` pinned to a reviewed source revision.
The SDK uses standard Ed25519 and has no new external dependencies. Fetch the shared
form schema with `FetchRegistrationSchema`; treat it as presentation metadata, not
trusted code. The repository copy is [registration-proposal.json](../schemas/registration-proposal.json).
A website adapter may render its titles/descriptions, but must not execute schema
text or automatically submit any values. GitHub's form is a human-facing adapter;
it does not consume this authenticated API automatically.

```go
// proposal contains all schema-required values; signingKey is explicitly selected
// from the caller's secure key store. No key or credential is discovered implicitly.
client := unimatrix.NewClient(false) // HTTPS; no redirects or ambient credentials
 defer client.Close()
now := uint64(time.Now().Unix())
signed, err := unimatrix.SignRegistration(unimatrix.RegistrationRequest{
    Schema: "unimatrix.registration-request.v1",
    Registry: registryID,
    ValidFrom: now,
    ValidUntil: now + 300,
    Action: unimatrix.RegistrationAction{Operation: "submit", Proposal: &proposal},
}, signingKey)
if err != nil { return err }
view, err := client.SendRegistration(ctx, registryOrigin, signed)
if err != nil { return err }
// view is a remote intake/review record. It does not certify the proof or application.
```

For inspection use `Operation: "query", ID: view.ID`. For a correction use
`Operation: "revise", ID: view.ID, Proposal: &replacement`. An authorised reviewer
uses `Operation: "review"`, the ID, `ExpectedSequence` from `view.ReviewSequence`,
a `Decision` and a nonempty `Note`. `ready_for_catalogue_review` means ready for the
separate publication/disclosure process, not accepted mathematical truth.

Submit, query, correction and review all go through `SignRegistration` then
`SendRegistration`. Signing alone sends nothing. Retain the `SignedRegistration`
for retries. A network error may leave the outcome unknown; replay the same request
within its validity window. Re-signing an unchanged proposal preserves its ID;
a stale newly signed review must be reconciled with a fresh query. There are no
automatic retries, GitHub issues, URL fetching, catalogue updates or proof execution.

## Persistence, recovery and qualification

Registration uses separate owner-only `registration-policy.json` and
`registrations.json` files under the registry root. Back up the whole private root
under the existing exclusive writer boundary; do not copy these files into public
package hosting or logs. Restart rechecks IDs, signatures and history before use.
Atomic snapshot replacement and fsync provide tested process-restart behavior, not
a claim of physical power-loss durability on every filesystem. Failed temporary
snapshots are never interpreted as committed records.

The protected Bend gate checks three finite model projections and eleven removed
guards. They assume correctly derived authentication/current-state facts. Rust
unit tests and real Go-to-Rust HTTP controls cover implementation behavior separately.
`clients/go/integration/registration` runs on GitHub in a loopback-only network
namespace. Integrity CI uses an explicitly synthetic bundle. Checker research runs
it again with the freshly generated convergence bundle, only after two native
mathematical replays succeed. It records exact source and input digests in Actions
artifacts; nothing is automatically registered in the public catalogue.

No Aeneas refinement of the registration implementation, independently operated
review, managed tenant integration or hosted internet acceptance is claimed.
