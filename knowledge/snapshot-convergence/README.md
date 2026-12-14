# Conditional snapshot convergence

**Reusable knowledge package:** `snapshot.conditional-convergence`, version **0.1.0**.
This is the maintained package source, not an application-verification example.
See [package.json](package.json) for the immutable identity, source hashes and
publication references, and the [published bundle and assets](https://github.com/abakuc/unimatrix/releases/tag/knowledge-snapshot-convergence-v0.1.0).

| Material | Where to inspect it | What it establishes |
| --- | --- | --- |
| Behavioural specification | [snapshot.allium](snapshot.allium) | Abstract snapshot transitions; no established refinement to application code |
| Statements and proofs | [Snapshot.lean](Snapshot.lean) | Eight checked declarations, including conditional convergence and counterexamples |
| Portable proof terms and expected identities | Published `convergence.bundle` and `request.json` | Inputs for independent native verification |
| Unimatrix's separate Bend admission model | [convergence-assumptions.allium](../../specs/allium/convergence-assumptions.allium) | Finite assumption guards; not a proof of a consuming application or the unbounded algorithm |

The relocation from `examples/convergence` preserves the Lean, Allium and initial
valuation bytes. The original release, inventory digest, publication commit and
package identity remain unchanged. Historical release documentation may retain
the word “example”; it is preserved as published rather than silently replaced.

Original specification and Lean proof: MIT, Abakuc. Exported Lean/Std definitions
retain Apache-2.0 attribution to Microsoft Corporation and Lean contributors; the
portable package preserves MIT AND Apache-2.0 and the upstream licence artifact.
This example contains no customer or private commercial implementation.

## Claim

A snapshot has a natural-number version and an arbitrary payload. Receiving a
snapshot accepts versions greater than or equal to the current view; older versions
are ignored. `apply_monotone` and `replay_monotone` establish non-regression for a
single update and any finite trace.

`rehydration_converges` establishes equality with the final authoritative snapshot
when that snapshot is actually delivered, the old view is not ahead of it, and every
later message has a version no greater than the final version. Later messages at
that final version must contain exactly the same snapshot. `current_stable` and
`replay_current` establish preservation after hydration.

The theorem does not establish network fairness, eventual delivery, reconnect
scheduling, authenticity, bounded-machine-integer arithmetic, concurrency, DOM
ownership or correctness of a Go/Elm/browser implementation. It is a finite-trace
conditional result, not an unconditional distributed liveness theorem.

The proof includes checked counterexamples: losing the final update can leave a
stale view; equal-version conflicting payloads can overwrite the current payload;
a future version can replace the selected current snapshot. Snapshot idempotence
alone does not recover a final dropped update.

## Specification and assurance

`snapshot.allium` describes accepting newer/equal versions and ignoring stale ones,
with an all-zero initial valuation. The Lean source models arbitrary payloads;
the Allium integer payload is an abstraction. Their correspondence is reviewed,
not mechanically proven refinement. The arithmetic Allium contract is syntax/type
checked with pinned Allium 3.0.3, outside the finite evaluator's supported subset.
A separate finite assumption-admission projection in specs/allium is evaluated
through the existing protected Bend gate with three removed-guard controls. That
projection is not a proof of the unbounded snapshot implementation.

The public reference producer checks eight registered Lean declarations, rejects
sorryAx, a weakened registered theorem and an invented axiom for their expected
reasons, exports proof terms, and runs two fresh offline native replays. A weakened
proof package must not satisfy the original statement. Original results and exact
source/tool identities are recorded in the matching run, not established by this
README. No formal implementation verification is claimed.

## Independent use

The portable distribution contains convergence.bundle, request.json, the original
Lean/Allium source, initial valuation, licences and an exact asset inventory.
It has no implementation subjects or empirical evidence. All required knowledge
objects are embedded; approved Lean 4.36.0 and the native sandbox must be retained
separately. Source and documentation remain public even if run artifacts expire.

Use a separately trusted Unimatrix 0.1.0 or qualified compatible verifier. Select
and inspect the expected package and seven request identities independently of
untrusted discovery results. Follow specs/native-lean-replay.md for the approved
Linux x86-64 host, toolchain tree and sandbox requirements. No account, private
Vinculum installation or Abakuc service is needed for retained-artifact replay:

```sh
unimatrix verify --offline convergence.bundle --expect PACKAGE_ID
unimatrix verify-lean --offline convergence.bundle --request request.json \
  --installation /path/to/lean-4.36.0-linux \
  --sandbox /path/to/bwrap --sandbox-sha256 APPROVED_BINARY_DIGEST \
  --evidence-directory /path/to/new-private-evidence
```

The first command checks integrity only. The second executes mathematical replay
and retains its own original result. Neither establishes application correctness.
To reuse this knowledge, establish the application's correspondence to the snapshot
model and its assumptions. A test result for one source revision does not silently
apply to another. Project-specific tests and private implementation evidence belong
in separately addressed, explicitly scoped relationships or private forks.

## Publication boundary

The public example is reusable knowledge and open reproduction infrastructure.
It is not the commercial orchestration that selects or applies it to a customer's
project. The curated directory uses an exact file allowlist and contains no raw
execution logs, customer subjects, private paths, credentials or commercial source.
Private Vinculum consumer evidence remains private and cannot be copied into this
public bundle by a successful verification result. Publication requires separate
authority; a proof is not disclosure approval. Same-operator reproductions do not
establish independent operators.

The separately qualified publication adapter may preserve this allowlist under
`knowledge-snapshot-convergence-v0.1.0`. Publication status and original run
receipts, not this proposed tag name, determine availability. This knowledge tag
does not replace the latest software release. Its inventory describes transport
bytes and is not a signed mathematical attestation.
