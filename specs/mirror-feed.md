# Retained feed cursor for review

Supplement for #78 and #79. Freeze this document and its [cases](../conformance/mirror-feed.tsv)
with [ReplicaPage](allium/replica-page.allium), its [initial state](allium/replica-page.initial.json),
[ReplicaProgress](allium/replica-progress.allium), its [initial state](allium/replica-progress.initial.json),
the existing eight guard removals and [fault seeds](../conformance/feed-faults.tsv).
The finite rules are unchanged. This proposal specifies how a Linux mirror
supplies their external facts. It adds no live command, route or verification claim.

## Operator contract

Keep [mirror subscription v1](selective-mirroring.md), the existing package
files, mirror lock, selected export and explicit transport settings. Use the
existing typed IDs, [UMLG](persistent-log.md), DSSE and [feed profile 1](feed-adapters.md).
Do not import a second bundle format. Extend the existing CLI with three
explicit offline operations. Do not change the semantics of mirror sync.

```text
unimatrix mirror anchor DIRECTORY --pins FILE --checkpoint FILE
unimatrix mirror advance DIRECTORY --pins FILE --from ID --target ID --controls DIRECTORY
unimatrix mirror check DIRECTORY --pins FILE --expect ID
```

External pins are operator configuration. Require one strict JSON object of at
most 4096 bytes with exactly schema, boundary, registry, log, issuer, origin,
policy, signer, genesis and subscription. Schema is unimatrix.mirror-feed.v1.
Boundary must be public. RegistryId, LogId, PolicyId, public Ed25519 key
in provenance notation, signed genesis CheckpointId and mirror configuration
EvidenceId use their existing canonical strings. Issuer is an independently
assigned opaque scope identifier of 1–128 lower-case ASCII letters, digits
or hyphens. Origin is an explicit HTTPS origin with no credentials, path,
query or fragment. Use the existing origin checks. Reject ambiguous or
duplicate keys, unsupported versions and unrecognised fields. Store the
original pin bytes privately and compare byte-for-byte on every call.

Pins, expected current ID and requested target ID come from outside the
mirror and the response directory. Bind one log and one subscription for
the lifetime of the directory. A new origin or key requires separately
approved migration. A filename, cached result, URL or envelope key hint
cannot replace a pin. No automatic discovery or network fallback.

## Import and restart

Anchor only an empty feed under a pre-existing mirror lock. Verify the
checkpoint under the pinned signer and log, reconstruct the empty tree and
compare genesis. Refuse reinitialisation with different bytes. Preserve a
second copy of the committed ID independently after each successful operation.
Losing every independent copy prevents detection of a complete local rollback.

Advance consumes a private directory containing exact response bodies named
capabilities, checkpoint, consistency and page-N, where N is the canonical
decimal zero-based start index. Request 16 leaves or the remaining suffix
when shorter. Retain the originals with the target. No symlinks, extra files,
paths from response data or executable content. Enforce the profile limits
before parsing. The importing operator is responsible for selecting the origin
and preserving transport negotiation evidence. Offline verification reports
transport provenance as unverified. A valid signature alone cannot certify it.

1. Under the existing lock, check owner, file type, permissions, link count,
   configuration binding and externally expected current ID. Revalidate the
   committed chain from genesis. Do not use the local append helper to adopt
   unsigned pending state. Stop on a missing link or changed byte.
2. Check capabilities, signed target, pinned parent and consistency before
   accepting any page. Replay every page through Negotiated and Pull. Enforce
   ReplicaPage.Stage on every page. Recompute the entire target root. Preserve
   conflicting signed roots for comparison without advancing. Replaying an
   already installed target requires revalidation and returns unchanged.
3. For each selected leaf in the prefix, revalidate the existing mirror bundle
   and its dependency closure against that PackageId. Missing selected bytes
   stop advancement. Record every unselected leaf by exact index and ID as
   skipped. The caller cannot submit a skip list. A selected package absent
   from the prefix is outside the logged set. Never infer that it was included.
4. Retain original controls, parent binding, recomputed UMLG and skip records
   in an immutable private generation keyed by target ID. Sync each file,
   generation, parent directory and selected package files before committing.
   Apply ReplicaProgress.Advance only after rereading and checking those bytes.
   Create and sync a pending pointer, sync the directory, atomically rename
   over current, then sync the directory again before reporting success.
5. Before rename, current stays at the old ID. After rename an I/O failure
   gives an uncertain outcome. Check both possible IDs independently before
   retrying. Never roll back to make a retry pass. A pending pointer cannot
   confer success. Resume only by an explicit identical advance after replay
   of the parent and every staged input. Quarantine conflicting or partial
   state without automatic deletion. Check is read-only and never promotes it.

Limit to 128 leaves, one pending generation, 129 committed generations
including genesis, eight pages per generation and 256 KiB per control or
UMLG file. Limit skip lists to 32 KiB and each pointer to 256 bytes.
Require an external storage quota including metadata and quarantine.
Preserve the mirror's tighter bundle and subscription limits. Stop at quota.

## Output and evidence

Report current and requested IDs, pin and subscription digests, signer, log,
policy, scope, original control digests, consistency scope, inclusion and
retention per package, explicit skips, missing dependencies, operation and
commit outcome. Record current freshness and revocation as unknown. Distinguish
unchecked authority, proof execution and qualification from verified integrity.
No inclusion-only result establishes package completeness. No release,
publication, observation credit or policy approval follows from advancement.

Retain the exact fixture inputs, negative mutations, before and after directory
inventories, subprocess results and tool digests for each case. Test a fresh
process with networking disabled. Interrupt at each write, sync and rename.
Repeat with a deliberately omitted persisted guard and require the negative
control to expose premature cursor movement. Test physical durability and
provider outages separately. Roll back by disabling the added commands and
preserving state. Existing selected export must remain available independently.
