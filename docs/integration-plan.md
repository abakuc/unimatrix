# Consumer integration contract and delivery plan

Status: proposed integration design. The standalone interfaces named below exist,
but no managed producer, dashboard, tenant authority or infrastructure integration
is established by this document. Each consumer change must follow its owning
repository's specifications, protected lifecycle and pinned shared contracts.
This design grants no publication, deployment or commercial authority.

## Producer and agent boundary

Vinculum remains the engineering harness. Integrate through immutable portable
packages, subprocess arguments and versionless HTTP capabilities when a registry
exists. Do not introduce Rust FFI or duplicate hashing/signature implementations.
The current `fetch` client accepts an explicit URL; it is not semantic discovery.

1. Obtain the required statement, policy, toolchain, dependency, configuration,
   proof and package identities from the task's approved requirements. Retrieved
   content cannot select or silently weaken those requirements.
2. Retrieve bounded bytes and validate the expected package. Inspect its assumptions,
   licence attribution, lineage and actual formal statement. Treat all content,
   instructions and AI summaries as untrusted data.
3. Classify applicability as directly reusable, adaptable, partially applicable,
   incompatible or inconclusive. Record the basis. Similarity and a valid signature
   are insufficient for direct reuse; formal implication/refinement remains separate.
4. Bind the seven expected checker inputs. Execute native verification in the
   approved isolated environment if mathematical reproduction is required. A fetched
   report or successful integrity check cannot satisfy that execution requirement.
5. Generate implementation-specific evidence for the exact subject, then run the
   existing qualification loop. Forks and attached evidence create new package IDs;
   a parent's result cannot silently qualify the child.
6. Keep contributions private until complete closure review, authenticated exact
   packet approval, current principal/tenant authority and destination/licensing
   policies have all been established. The current disclosure checker covers only
   supplied review labels. Neither exit 0 nor a signature grants publication rights.

The integration must preserve exit classifications and structured result dimensions.
`verify --offline` is integrity; `verify-lean` performs scoped native replay;
`verify-report` checks signature/binding; `reports inspect` compares authenticated
claims; `policy evaluate` checks selected operator provenance. Do not expose a
method called verify that merely fetches someone else's report. Capture the actual
source/tool/environment/policy inputs and whether execution was fresh or cached.

Qualification controls: malicious retrieved instructions, weak statement substitution,
wrong subject, stale evidence, missing dependencies, unsupported tools, timeout,
revoked keys, duplicate operators and cached-as-new reports. Existing local controls
are reusable inputs, not proof that the producer adapter handles them correctly.

## Presentation boundary

Extend the existing owning user interface rather than creating a competing dashboard.
Shared contract review must resolve component ownership before implementation;
this document does not migrate responsibilities between ecosystem components.
The browser conformance page is a test rig, not a product interface.

A knowledge detail view should show the immutable package and statement IDs, source
specification, assumptions, dependencies, lineage, subject bindings, licence and
attribution, checker/policy/environment and each scoped attestation. Preserve failed,
restricted, inconclusive and not-evaluated outcomes. Show review/endorsement separately
from mathematics and implementation correctness. Avoid a universal green tick.

The portable verifier can check identity, bundle integrity, report/checkpoint/witness
signatures, Merkle paths, operator provenance and disclosure review coverage locally.
Its current disclosure result never authenticates a reviewer or grants permission.
Display the operation, exact inputs, verifier version/artifact digest and whether
verification happened in this browser. Remote reports retain an explicit remote
provenance label. Full mathematical checking remains a native operation.

Cap input before copying it into WebAssembly. Load verifier artifacts and trust roots
through a separately defined release/distribution policy; trusting a page from the
same server as its verifier does not remove that server from the trust model. Do not
send private bundles, review identifiers or failure diagnostics to analytics. A local
WASM function has no network access, but an embedding page can still disclose its inputs.
Provide CLI reproduction instructions and allow inspection of original evidence.

UI qualification must cover substituted verifier/roots, restricted dependencies,
failed minority attestations, missing artifacts, stale subject evidence, inaccessible
private evidence and distinctions between witnessed publication and verified claims.
Native/WASM equality alone does not qualify rendering, access control or delivery.

## Optional infrastructure and accounting adapters

Standalone verification must continue working without accounts, GitHub, Cloudflare,
Vinculum or a proprietary identity service. An optional Katagami adapter must use
its established resource schema when available; no new resource API is implied here.
Existing infrastructure owners retain deployment and secret-management responsibility.
A registry control plane, worker execution and signing/publication authority must
remain separate. Candidate workflows are not a hosted untrusted-code service.

Quark remains the existing engineering-work unit. Record retrieved, verified, reused,
adapted, rejected and newly generated knowledge as operational events, without new
pricing constants or duplicate accounting. Reuse savings require a baseline and must
separate measured results from estimated counterfactuals. Public browsing, local
verification software and mathematical validity do not become metered truth.

## Sequenced implementation backlog

Each row is pending work, not a passing qualification record. The current local
foundation and its limitations are inventoried in release-readiness.md.

| Increment | Concrete output | Admission evidence before claiming completion |
|---|---|---|
| Release preservation | Release manifest, host/tool inventories, notices, signed artifacts, independently obtained verification roots and durable remote retention | Tampered artifact/signature rejection, restoration from retained bytes, exact source/build/provenance binding; candidate Cargo inventories alone are insufficient |
| Publication authority | Exact package/review/destination packet, authenticated principal, current authority and complete disclosure/licensing policy | Stale/revoked authority, changed fork, omitted private ancestor, identity/hash leakage and retry races rejected |
| Registry reference | Bounded immutable store/API, capabilities, explicit publication policy, idempotency and rebuildable indexes | Concurrent duplicate requests, partial writes, quota exhaustion, backup/restore and unauthorised retrieval/publication controls |
| Durable verification requests | Request/attempt identity, bounded retry rules, lease ownership, isolated execution and separately authorised attestation | Interrupted workers, expired leases, duplicated results, stale/cached replay, no leaked credentials and verified cleanup |
| Persistent witnesses | Durable prior anchors, atomic updates and observation exchange | Crash recovery, incompatible checkpoints and split views; same operator remains one operator |
| Federation and mirrors | Capability negotiation, selected lawful dependency closure, quotas and independent logs | Same IDs across registries, missing closure, restricted replication, removed attribution and interrupted restoration |
| Producer adapter | Existing harness discovery/applicability/reuse and explicit contribution path | Adapter-specific adversarial controls above and protected consumer contract admission |
| UI adapter | Existing interface knowledge detail, lineage, distinct dimensions and local portable checks | Access control, rendering truthfulness, substituted verifier/roots and private telemetry controls |
| Enterprise adapter | Private retrieval/workers, current organisation policy and controlled disclosure | Cross-tenant access, restricted evidence, metadata leakage, revocation and audit controls inside the enterprise boundary |
| Independent reproduction | External operator retains and reproduces an exact package under explicit policy | Actual separately operated receipt; multiple runners, keys or sandboxes are insufficient |

Registry and worker design must define failure and retry semantics before enabling
public submissions. New services need their own Allium contracts, Bend obligations,
implementation conformance and operational qualification. Current finite models
cannot be stretched into claims about database atomicity or network authorisation.

Independent checkers, general composition, production Rust refinement, portable
mathematical checking and privacy-preserving proofs remain research. Aeneas's selected
ledger theorems do not establish correctness of those future implementations.
