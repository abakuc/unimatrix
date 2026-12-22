# Unimatrix evidence feed v1 · specification proposal

Decision sought on this exact head, [rule matrix](evidence-integrity.md),
[qualification fixtures](../conformance/feed-faults.tsv), two Allium projections,
initial valuations and manifest mutations. No service, authority, implementation
or proof is introduced by this proposal. Keep existing compatibility promises.
The first use case is verifying a small retained publication history without
contacting its operator. A single static bundle already covers a single snapshot.
The feed adds ordered changes and comparisons between independently held views.

## One authority stream

Pin one immutable tuple of distribution boundary, registry, LogId and issuer
scope out of band. Each registry in this profile serves exactly one log. A
display name is never the trust anchor. Reject log remapping or reuse across
tenants. Initialise at the canonical empty tree. Accept appends only while open.
Seal on capacity or a signed administrative closure. Continue serving retained
proofs subject to access policy. Retire hosting only under declared retention
terms after export and restore checks. A successor needs a separately trusted
binding to the final signed checkpoint. It cannot silently reset a cursor.

Reuse [publication admission](registry-publication.md), including its signed
intent, limits and current policy recheck. Only a complete authorised package
may be logged. Admission for distribution and issuer authority for an embedded
claim are distinct. Require the signed report and its exact request, validated
per [report signatures](report-signatures.md), before accepting a report claim.
Use the tuple of DSSE payload type, EvidenceId of exact report bytes and
independently verified 32-byte Ed25519 issuer key for
deduplication of endorsements. Never use envelope formatting or key hints to count
another claim. Preserve original envelopes in the reviewed closure. Unsupported
claim types remain opaque and unevaluated. A correction needs a new package linked
to its original per [lineage](local-contributions.md). Revocation requires an
independently authenticated policy update naming the key, effective time and
prior policy digest. Until an approved signed policy history is supplied,
current revocation is unknown. No automatic key discovery.

Public retrieval exposes only reviewed package content, log entries, signatures
on checkpoints and paths. Keep publication packets, reviews and grant details
private. Historical publication rights require separately authorised access to
those inputs. Never infer them from the public log. Managed registration grants
no publishing rights. Disable private network routing until a separately reviewed
tenant adapter rechecks read, retry and subscription access on every operation,
separates stores and keys, redacts logs and denies discovery uniformly. Isolated
operation imports approved files only.

## Append and recovery

The raw leaf is the canonical ASCII PackageId alone, without newline. Position
is the zero-based index in [UMLG](local-log.md). Preserve the existing
[persistent log](persistent-log.md) limits of 128 leaves and 64 KiB per leaf.
The registry packet limit remains 24 MiB. Reject duplicate or unknown packet fields (retain DSSE extension rules),
unknown versions, trailing bytes and overflow before committing. Pin the policy,
key assignments, clock source, retention deadline and quotas externally.

[Issue](allium/feed-receipt.allium) projects one receipt decision. All four
facts must refer to the same log, package, operation and committed prefix.

1. **available** requires verified content-addressed bytes under retention
   protection. Read back staged objects, recompute their digests and check closure.
   On interruption inventory private orphans by digest. Retry validation or
   quarantine. Never serve staging or reclaim referenced or in-flight objects.
2. **admitted** requires the original packet validation, current authority,
   explicit disclosure and budget, including on retry. Serialize policy activation
   with admission. Recheck after any asynchronous operation before mutation.
3. **committed** requires durable atomic insertion of immutable packet reference,
   leaf, unique (log,index) and (log,PackageId) bindings, advanced size and pending
   checkpoint job against the expected parent. Concurrent distinct writers must
   rebase and revalidate after a lost comparison. An exact replay returns the
   original position. Changed packet for one identity is a conflict. Pending
   entries reserve their positions and remain invisible until checkpointed.
4. **checkpointed** requires a separately signed [checkpoint](signed-checkpoints.md)
   for exactly this prefix, verified against recomputed state and persisted with
   its receipt binding before response. Do not allow another append while pending.
   Reconcile by rereading the durable job after restart and retry signing the same
   digest. A stale job cannot advance a different parent. If eligibility is lost,
   quarantine and halt for review without reassigning the position. Recheck
   availability and authority before success. A lost response can be recovered
   by exact retry. Return the committed index, PackageId, original checkpoint
   envelope and inclusion path as evidence of inclusion only. Acknowledge no
   cross-store atomicity or indefinite availability.

## Synchronisation

[Advance](allium/replica-progress.allium) projects one prefix transition.

* **authenticated** checks the pinned scope, log signer and exact canonical
  signed checkpoint. An expired policy never establishes present endorsement.
* **consistent** checks [consistency](merkle-verification.md) from a separately
  retained previous checkpoint. Identify an empty anchor as bootstrap. Reject
  rollback. For equal size, identical root is a no-op. Retain both authenticated
  conflicting roots as a discrepancy. A missing path leaves extension unknown.
  A bad path blocks advancement but alone cannot prove equivocation.
* **included** checks every contiguous new index, exact leaf bytes and path to
  that same target, then recomputes the complete prefix root. Bound each pull
  to 16 leaves, request by next index and target CheckpointId. Reverify prior
  staged pages on restart. Sparse inspection never advances a full replica.
* **persisted** requires durable storage of verified prefix, signed checkpoint,
  paths and selected packages before atomic cursor replacement. Keep the prior
  verified cursor on error. Record skipped artifacts explicitly. Rebuild search
  from revalidated committed leaves. Revalidate retained bytes on every export.

Poll after reconnect and periodically within a configured budget. Optional hints
may only trigger a pull. Bound pending hints to one per subscriber and disconnect
slow consumers. No delivery guarantee. Independently pinned witnesses may compare
pairs using [witnessing](checkpoint-witness.md). Report absent, disputed and
verified observations distinctly. No global split-view prevention is assumed.

## Decision and review

Use [provenance policy](provenance-policy.md) with explicit Unix seconds and
inclusive start, exclusive end. Unknown time or skew across a validity boundary
precludes a current verdict. Rotation preserves historical pins. Without trusted
time, a claimed signing date cannot clear a compromised key. Keep the original
policy, later withdrawal and both decisions. Export the unchanged portable bundle,
UMLG, signed checkpoints, proofs, authorised policy history and dependencies as
[release inventory](release-delivery.md) assets within its file and size limits.
Refuse excess dependencies without claiming completeness. A partial inventory lists absent
dependencies separately and must never enter complete package admission.

Report input digests, trust pins, policy, time and each of integrity, signature,
authority, inclusion, consistency, witnessing, specification binding, proof replay,
qualification, freshness and current revocation separately. Distinguish invalid,
missing, unknown, skipped, attested and reproduced. A receipt or advance leaves
qualification unestablished. A control projection may cite these observations
under the [OCAF experimental graph](https://github.com/abakuc/ocaf/blob/912e30c52ced01a33fac76fae7b72ba8e8ee62ea/specs/protocol.md)
only with explicit goal, artifact, specification, assumptions and current inputs.
Withdraw affected support on dependency change or expiry. Keep recorded failures.
No new control approval or compliance follows.

Require exact-head specification review before behaviour changes. Acceptance
requires bounded parser and protected kernel results for both projections and
all removed guards, implementation trace comparison, all applicable fault fixtures
including corruption controls, independent restore and operator review. Separate
platform observations from local tests. No authority derives from a model input.
