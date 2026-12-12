# Generic ledger knowledge workflow

This independently authored MIT example contains no customer code. It specifies an
integer transfer, then adds non-negative amount and sufficient-funds preconditions
and a non-negative debit guarantee. Inputs outside the fork's preconditions have no
authorised transition. Neither specification models concurrency, persistence,
authorisation, retries or a complete financial ledger. Zero is a valid initial
valuation of every field. These arithmetic Allium contracts are checked with pinned
Allium 3.0.3; they exceed the protected evaluator's finite enum subset and are not
misrepresented as its finite Bend proof inputs.

The Lean theorem `transfer_preserves_balance` states the sum invariant. The added
`transfer_preserves_non_negative` states the guarded debit invariant. The mapping is
explicit and reviewable but is not a mechanically established Allium-to-Lean
refinement. The Rust pilot adds bounded u64 arithmetic and error behavior; its exact
source is a separate subject. Its tests and Aeneas proofs have their own scopes.

The remote integration demonstration will create an original package, fork it,
extend its theorem set, attach newly executed Rust test evidence, check the resulting
proof under the native supervisor, sign its report with a public test identity,
preserve it locally and export it with networking disabled. It must retain the
parent's bytes and licence attribution and reject a report checked against the wrong
package request. No signature or parent relationship confers mathematical validity.

Exported Lean/Std definitions retain their upstream Apache-2.0 notices in addition
to this example's MIT attribution. The package licence therefore preserves both;
root MIT licensing does not relicense third-party definitions. Test signing seeds
are public fixtures created outside retained artifacts and removed after use.

The native proof executions use separately started sandboxes on the same runner
and under the same operator. Infrastructure diversity is not established. There are zero independently established operators. Attached test evidence
is submitted and signed claims remain claims; neither is automatically independently
reproduced. The demonstration also records the package identities and signed report in local
immutable history snapshots, checks inclusion, authenticates checkpoints and reproduces
a separately keyed witness statement. An authentic conflicting checkpoint must be
rejected. Both keys remain controlled by the same operator. There is no public registry
publication or browser result in this demonstration. Full artifacts stay with the GitHub run for 30 days.

The recovery extension deliberately places a truncated bundle in a separate store.
Retrieval and re-pinning must reject it without changing the fragment or creating
an output. A valid export is restored into a new private store, revalidated and
replayed in a third sandbox with a distinct execution identity. This is a controlled
incomplete-write drill on one filesystem, not power-loss testing or independent
storage reproduction. Qualification is scoped to the exact source/run.
