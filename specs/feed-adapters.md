# Feed adapter decisions for review

Scope is one public log as defined in [evidence feed v1](evidence-feed.md).
This packet fixes the inputs to three decisions before any service changes.
The Allium models project one decision at a time. Reset clears a projection
for the next comparison. It must never erase an accepted record. No model
authenticates a key, performs I/O or establishes qualification.

## Historical observations

Reuse [the persistent witness](durable-witness.md), its DSSE envelopes and
the existing [checkpoint relationship](checkpoint-witness.md). The operator
selects the expected log, starting checkpoint, signer pins, role assignments,
policy chain tip and administrative domains from an independent source.
Keep old assignments, denials, withdrawals, their authorisations and the exact
decision inputs. Never import a grant from the history it purports to approve.

Evaluate ObservationWindow.Credit for one observation and one requested time.

* anchored requires both original checkpoint envelopes, expected prior ID,
  log, full consistency path and witness envelope checked against locally
  reproduced bytes. Equal states add no observation. Empty bootstrap alone
  cannot earn extension credit.
* assigned requires separate log and witness keys and independently controlled
  operators for this scope under an authenticated policy chain. Pin every
  revision by digest and predecessor. Refuse a gap, fork or substituted tip.
  Count each operator at most once per pair, including during rotation.
* timely requires trusted observation seconds and a known uncertainty interval
  wholly within all applicable half-open windows. Use checked unsigned seconds.
  An effective withdrawal excludes that second and later times. Unknown
  compromise onset suspends credit. An issuer date cannot establish precedence.
* uncontested requires no known authenticated incompatible root for either
  selected size. Compare by log and size before collapsing repeats. Store both
  originals on discrepancy, suspend progress and report the pair. Preserve a
  shorter valid checkpoint as stale. Missing extension evidence leaves continuity
  unknown. An invalid path fails verification but cannot alone establish a fork.

Keep historical and current results separately. For example, an observation
at 19 with a trusted zero-width interval can retain historical credit under
a key withdrawn at 20. At 20 it cannot establish current eligibility. With
an interval spanning 19 and 20 report uncertainty. Without a separately
authenticated current policy and revocation snapshot report current status
unknown, even if the last retained decision succeeded. Distinguish missing
observations from rejected signatures and disputed histories. No quorum or
prevention of unobserved split views is implied.

## Completing a pending append

One SQLite object serializes one log. Keep the immutable binding, activated
policy epoch and visible head separately from the reserved size. Require
0 <= visible <= reserved <= 128 and reserved - visible <= 1. Uniqueness covers
(log, index) and (log, PackageId). Preserve all original packet bytes privately.

Upload immutable, digest-addressed objects with create-only writes. Read back
and verify their complete closure against the policy and retention deadline.
Record unreferenced uploads for private reconciliation. Never collect an
in-flight or referenced object. On uncertain existence stop and retry inspection.
A synchronous reservation commit compares the parent and epoch, rechecks
admission, inserts the next position and creates one durable pending job.
There is no cross-store commit. Pending rows cannot appear in any read,
discovery result or hint. Serialize policy activation through the same object.

The signer receives only the exact prospective checkpoint via a separately
authorised binding. No seed is stored by the feed. After external work, derive
PendingCheckpoint.Finalize inside a fresh serialized comparison.

* reserved requires the same pending job, log, package, original packet digest,
  index, parent and prospective size. A stale completion cannot finalise another job.
* unchanged requires unchanged active epoch, current admissibility, clock and
  quota checks and the same visible parent. Reject after a lost comparison.
* retained requires verified content and a retention guarantee still covering
  the deadline. A stale existence check is insufficient.
* authenticated requires the expected signer and exact checkpoint over the
  recomputed prefix plus successful inclusion for this package and index.

On eligibility commit original envelope, path, receipt binding and visibility
advance together with removal of the pending job. No await inside either
SQLite commit. Use the existing FeedReceipt.Issue decision after durability
and a final eligibility check. A rejected or uncertain commit cannot return
success. On restart recover by durable state, verify the last independently
retained anchor and recompute the prefix. A mismatch stops the writer.
Retry the identical job on transient failure within a configured attempt
budget. Halt on exhaustion, invalid signature or lost authority. Never reassign
a reserved index. An exact retry rechecks current access and compares the
complete packet before returning the original inclusion material. Different
bytes for that package conflict. Notification failure cannot undo publication.

## Negotiated retrieval

Keep the [existing registry](registry-publication.md) unchanged for legacy
clients. Select a separately configured HTTPS base for each public log.
Require the request and response header Unimatrix-Feed with the sole value
1 on feed operations. Missing or unsupported negotiation cannot authorise
a write or fall back to legacy publication. Clients pin the profile out of
band before sending a packet and check capabilities first. Reject redirects,
ranges, compression, duplicate keys or headers controlling interpretation,
unknown fields, non-integral or padded indices and unsupported schemas.
Use exact existing typed identifiers, ordered MerkleHash arrays and canonical
padded base64 for embedded original bytes. No new signed format.

| Operation | Profile 1 response |
|---|---|
| GET /capabilities | Existing registry capabilities plus log, page_limit (16), capacity (128) and hints (false). Match registry and log against local pins. |
| GET /checkpoints/latest or /checkpoints/{size} | Original DSSE envelope bytes for a visible signed checkpoint, including signed genesis at zero. |
| GET /entries/{target}/{start}/{count} | Object with target (CheckpointId) and entries, an array of exactly count objects with index, package and path. Reject overrun. |
| GET /proofs/inclusion/{target}/{index} | One entry in the same shape as a page element. |
| GET /proofs/consistency/{old}/{target} | Object with old and target CheckpointIds and path. Both states must be visible. |
| GET /packages/{id} | Existing application/octet-stream bundle, unchanged and revalidated, at most 16 MiB. |
| POST /packages | Existing authenticated application/json packet up to 24 MiB. Extend the registry response with index, checkpoint (original envelope in base64) and path. The created or existing indicator is outside the immutable inclusion material. |

Control bodies use application/json, at most 256 KiB. Bound headers to 16 KiB,
one request to 15 seconds, four simultaneous requests per origin and three
retries after the initial request. Require operator byte and concurrency quotas
before accepting traffic. Retry only interruption, 429 or 503 with bounded
backoff respecting Retry-After or defer. Use 400 for malformed input, 401 or
403 for unauthenticated or prohibited public writes, 404 for absent or hidden
resources, 409 for conflicting packets, 413 for excess bytes, 415 for unknown
profile, 422 for invalid evidence and 503 for pending work. Return no private
identifiers in errors. No private route, live subscription or remote key discovery.

Evaluate ReplicaPage.Stage before retaining any candidate page.

* negotiated binds the pinned origin, profile, registry and log to this pull.
* targeted requires the exact verified signed target and checked consistency
  with the separately retained anchor. Pin both across all pages.
* contiguous requires the next zero-based index, no omission or duplication,
  and each canonical PackageId leaf proven against that same target.
* bounded requires 1..16 entries, checked arithmetic within target size, all
  control limits and the [proof bounds](merkle-verification.md).

Staging never moves the verified cursor. Start the next request at start plus
count. Revalidate every staged page on restart or discard staging. If the latest
head changes, finish the pinned target or restart at the prior verified cursor.
Recompute the target root from all leaves. Apply ReplicaProgress.Advance only
after durable storage of required bytes, explicit skipped dependencies and
proofs. Atomically replace the cursor last. Ignore duplicate hints and poll
after loss. A sparse inspection cannot advance a full cursor.

## Reproduction obligations

Use [adapter controls](../conformance/feed-adapters.tsv) in field order above,
with 1 meaning yes. Remove each guard separately and require its corresponding
invariant to fail. Compare a concrete trace with each projection, keeping
the actual input digests, trusted time, policy revision and original response.
The [fault schedules](../conformance/feed-faults.tsv) supply the seeds.
Replay F25–28 and F41–44 for observation, F01–14, F17 and F46–49 for append,
F14–16, F19–24, F29–30 and F40 for retrieval. Preserve the prior cursor and
both sides of every discrepancy. Require independent storage, outage and
platform trials before any operational claim.

## Required proof runs

The pinned runner accepts at most 33 models at a time. Require both the
unchanged [31-model registry](../proofs/local-verification-manifest.json)
and the [three additional models](../proofs/feed-adapters-manifest.json)
on the same commit. Each uses its separately controlled required input.
Refuse a missing run, partial inventory, mismatched revision, failed control
or unconfirmed cleanup. A baseline-only result cannot admit these adapters.
