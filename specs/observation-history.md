# Historical observation inputs for review

Proposed supplement to [Credit](feed-adapters.md) for #76, U11, U17–19,
U27–32 and U40. Freeze the [existing projection](allium/observation-window.allium),
[initial valuation](allium/observation-window.initial.json), four guard removals,
[adapter controls](../conformance/feed-adapters.tsv) and [history cases](../conformance/observation-history.tsv)
at the review commit. The finite decision stays unchanged. These cases refine
the external assigned and timely inputs. They require concrete conformance
before use. No root, signer, service or authority is installed by this proposal.

## Inputs selected outside the log

For one public registry log, obtain the distribution binding, log ID, independent
policy verification key, genesis PolicyId and expected tip PolicyId through
the existing operator trust process. Retain that decision separately. Never
select a key, operator, policy, time or current tip from a replica or a receipt.
Policy signing is distinct from checkpoint signing and observation. Refuse key
reuse across those roles. Operator independence needs external evidence.
An administrative transfer or a new policy root needs a fresh external decision
binding both histories. Halt automatic continuation across that boundary.

Store the original policy envelopes in the operator's private evidence store
alongside the [durable witness](durable-witness.md) material. Retain the exact
pins, observed time interval and source, applicable policy IDs, comparisons,
prior decision and external approval references for each evaluation. No secret
key belongs in this record. Use the existing package export and closure rules
only when disclosure is authorised. Omitted restricted dependencies make
historical authority unavailable to that recipient.

## Signed revision

Use [checkpoint DSSE processing](signed-checkpoints.md) with payload type
`application/vnd.unimatrix.observation-policy.v1+json`. Sign the exact canonical
payload using DSSE PAE. Recompute the existing PolicyId over payload bytes.
No ID is derived from envelope formatting. Retain distinct original envelopes.
Require the following fields in order, compact UTF-8 JSON without escapes,
whitespace or trailing bytes. Every string below has a closed ASCII grammar.
Reject duplicate or unknown fields, invalid keys, unknown schemas, noncanonical
integers and overflow. Compare reconstructed canonical bytes before acceptance.

| Field | Value |
|---|---|
| grants | 1–128 entries strictly sorted by key in ASCII order |
| log | Exact LogId from the pinned scope |
| previous | JSON null only at genesis, otherwise the preceding PolicyId string |
| registry | Exact RegistryId from the pinned scope |
| revision | Zero-based unsigned decimal integer, up to 127 |
| schema | unimatrix.observation-policy.v1 |
| valid_from | Inclusive Unix second |
| valid_until | Exclusive Unix second |

Each grant has fields key, operator, role, valid_from, valid_until, withdrawal
in that order. Reuse [provenance key and operator encodings](provenance-policy.md).
Role is log or witness. Times are exact unsigned 64-bit integers, including
in non-Rust readers. Each start precedes its end. Withdrawal is the string
clear, the string unknown for uncertain compromise onset, or an inclusive
effective second. The revision represents a full snapshot. Omission denies
that key under this snapshot. A later grant cannot change an earlier key's
role, operator or validity interval. Rotate using a new key. Carry withdrawn
keys forward as denied even after omission. Reject removal of recorded
withdrawal information, delayed withdrawal or resolution of unknown onset
without separate reviewed recovery. Keep all earlier decisions for audit.

Bound each payload to 48 KiB and each envelope to 96 KiB or the smaller
existing decoder limit. Cap input at 128 unique revisions and 12 MiB total
before decoding, including repeats. Exceeding capacity stops extension.
Never truncate a chain to make a decision.

## Replay

1. Start at externally selected genesis. Check every original signature, scope,
   schema, predecessor and consecutive revision through the selected tip.
   Require strictly increasing revision start times. A new revision supersedes
   the old at its start. A gap gives no coverage. Deduplicate exact policies.
   Keep both authenticated alternatives at a fork, suspend credit and report
   both IDs. A malformed input blocks this replay without proving a fork.
2. Use a separately pinned historical tip for the as-recorded decision.
   Require the entire trusted interval inside its applicable window and the
   intersection of both grants. Pass only authenticated assignments to Credit.
   Refuse intervals spanning a revision change. Report unknown when the time
   source or coverage is unavailable. Count one operator per checkpoint pair.
3. Re-evaluate the historical observation against separately authenticated
   later withdrawal information. Report any changed eligibility alongside
   the as-recorded result. For current eligibility use a separately selected
   current tip, clock interval and revocation snapshot. Offline absence gives
   unknown current status. A later snapshot cannot retroactively grant credit.
4. Replay original checkpoint and witness signatures with their historical
   keys. The initial adapter supports a single log key per pair. A pair
   crossing a log key change needs independent transition evidence and stays
   unsupported here. Rotating the witness key retains the operator identity.
   Never convert observation into qualification or assign authority to a mirror.

## Reproduction and rollback

For each case retain input hashes, exact bytes, selected pins and clock,
tool revisions, observed results and cleanup. Exercise the existing four
Credit mutations separately. Remove predecessor, tip and revocation checks
one at a time in isolated negative controls. Require the relevant case to fail.
Compare against a second reader in a separate administrative domain before
operational use. Keep existing checkpoint verification available if disabled.
Preserve all historical material and return unknown for unsupported policy
inputs. No network lookup, automatic recovery or change to publication rights.
