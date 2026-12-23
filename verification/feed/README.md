# Serial package positions

Proof candidate for [issue 75](https://github.com/abakuc/unimatrix/issues/75).
The [feed contract](../../specs/evidence-feed.md) uses zero-based positions and
a maximum of 128 identities for one log. The [implementation](../../crates/attestation/src/feed.rs)
plans an append or directs the host to compare an existing packet. This model
describes the resulting history only after the host has serialized admission.

Read [Prefix.lean](Prefix.lean) with the following assumptions.

* A natural number denotes one canonical package identity. Equality must agree
  with comparison of actual identifiers. Signature and digest security,
  canonicalization and policy are external assumptions.
* Start with a valid history under one registry, one log and one distribution
  boundary. The host rechecks authority, availability and the exact parent,
  serializes competing requests and durably commits each accepted reservation.
  Model rejected requests by omitting them. Count a replay only after comparing
  its packet. A no-op at capacity means no state change and grants no receipt.
  The model has no pending state, visibility, receipt, checkpoint or network.
* The partial function maps each identity to its original position. Validity
  requires every assignment to be in bounds, every position below the count to
  be occupied, and two occupants of one position to be equal. This represents
  the ordered history extensionally. No new authoritative index is required.

For U05, U08 and U23, `fresh_slot` places a new identity at the prior count.
`step` preserves validity and old positions. `trace` extends this to every
finite serial suffix. `idempotent` and `retry_after_suffix` cover immediate
and delayed exact retries. `saturated` prevents growth beyond the bound.
The two serial orders of a pair can differ. Proving the host selects a single
order, the storage engine never loses a reservation and the Rust implementation
refines this model remains separate work. Retain F01–03 and F23–26 as
implementation and operational obligations.

## Hosted replay

Use the checksum and Linux x86-64 Lean 4.36.0 archive pinned by
[checker research](../../.github/workflows/checker-research.yml). The existing
job checks fixed sources and cannot select this file. This candidate changes no
checker. After separately reviewed job admission, in an isolated hosted workspace
with that toolchain on PATH and networking disabled, run from verification/feed:

```bash
set -euo pipefail
lean --version
sha256sum Prefix.lean *.lean.fail
lean -DwarningAsError=true -o Prefix.olean Prefix.lean
export LEAN_PATH="$PWD"
printf 'import Prefix\n#check Unimatrix.Feed.trace\n' > Control.lean
lean -DwarningAsError=true Control.lean
for name in Collision Duplicate Reassign; do
  cp "$name.lean.fail" "$name.lean"
  if lean -DwarningAsError=true "$name.lean" > "$name.log" 2>&1; then exit 1; fi
  grep -i "decide" "$name.log"
  grep -Ei "false|refut" "$name.log"
done
```

Inspect the controls for the expected false concrete equalities. A failed import,
unrelated diagnostic or missing checker leaves the run inconclusive. Retain exact
revision, tool and input digests, output logs, execution environment, cleanup and
review outside Git. Never infer a checked result from a filename or a green
workflow that did not run these commands.
