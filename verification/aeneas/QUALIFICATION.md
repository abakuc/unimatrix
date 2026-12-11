# Qualification scope and reproduction

This pilot is not a general Rust verifier, a production ledger, an independent
checker or refinement of the whole Unimatrix implementation. Exact-candidate results
are recorded in [PR 14](https://github.com/abakuc/unimatrix/pull/14) and its linked
GitHub runs. Proposed checks in this document are not passing evidence.

The independently authored `pilot/src/lib.rs` is the input to both paths:

| Path | Input/toolchain | What a passing result establishes |
|---|---|---|
| Rust tests | Same source included by core integration tests; Rust 1.85.1 | Proptest and boundary observations for arbitrary bounded balances, zero, insufficient funds, overflow and unchanged inputs |
| Extraction | Charon 3f69bd9f; nightly-2026-11-25; Aeneas 0a8562fa | The selected source was translated, not that a property holds |
| Generated definition | Lean 4.36.0, pinned Aeneas backend and dependency lock | Generated Lean elaborates under those dependencies |
| Property proof | `Proofs.lean` imports the freshly generated `Ledger` module | Conservation on success and rejection of insufficient funds for the translated function |
| Negative control | Rust credit addition replaced by subtraction, freshly extracted | The same conservation theorem cannot be discharged for that mutant |
| Model gate | Existing protected Allium/Bend projections | Their admission/provenance/contribution invariants only |

The property proof adds mathematical natural-number values of bounded u64 balances.
It does not perform a potentially overflowing u64 total. Rust checks debit
subtraction and credit addition separately. The success theorem is conditional on
an accepted transfer; it does not assert that all inputs succeed. The error theorem
requires insufficient funds and asserts that specific error. Credit-overflow and
zero cases have implementation tests; no separate unrestricted theorem for those
cases is claimed in this increment.

Before reporting checked properties, the workflow requires a successful Lean exit
and an explicit transitive axiom inventory limited to `propext`, `Quot.sound` and
`Classical.choice`. A proof error can cause Lean to display `sorryAx`; that is a
failed run, never accepted evidence. Generated code is retained as a run artifact,
not replaced by a manually written model. The mutation must translate and elaborate
successfully before failure of its conservation proof can count as the control.

The upstream release archive, bundled Charon/Aeneas binaries, extraction Rust
compiler, generated LLBC and Lean, original/mutated source, theorem source and
backend lock are identified in the evidence. Backend dependency source revisions
come from its shipped lock; the workflow rejects changes to that lock. Upstream
precompiled Lean library caches remain trusted build inputs. This pilot does not
reproduce or independently certify those compiler/library builds.

Observed limitations: nightly extraction differs from the stable compiler used for
application tests; no compiler equivalence or executable refinement is established.
The immutable by-value arithmetic subset used here does not qualify borrowing-heavy
collections, arbitrary dependencies, unsafe code, asynchronous runtimes, syscalls,
cryptography or external processes. No new mandatory release gate is adopted.
Selected deterministic protocol functions are the next candidates after this pilot;
the application will not be redesigned merely to accommodate unsupported constructs.

Reproduction occurs on the `Aeneas feasibility research` workflow with immutable
source commits. All downloads/builds stay on the runner. Retained artifacts expire
after 30 days; they are not a long-term preservation service. Independent operators
and archival mirrors remain future qualification work.
