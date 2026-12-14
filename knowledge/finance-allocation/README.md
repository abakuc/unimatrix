# Reusable receipt allocation and budget arithmetic

Candidate, not yet qualified or published. Independently authored generic MIT
mathematics; no customer configuration or private implementation is included.

Finance.lean imports the existing public examples/ledger/Extended.lean as Ledger.
It reuses transfer_preserves_balance and preserves the original ledger statements
in a parent-bound portable package. New declarations cover exact receipt/credit
and outstanding-balance conservation, no over-allocation, fully paid invoices,
accepted reservation capacity, valid hold release, and a checked counterexample
to treating unrestricted receipt allocation as safe.

Amounts are unbounded natural numbers of one common unit; ledger balances are
integers. A consuming implementation must separately establish asset identity,
canonical parsing, bounded arithmetic and overflow rejection, atomic admission,
idempotency, authority, consent and externally verified receipt provenance. Hold
release arithmetic grants no cancellation authority after dispatch. The package
proves neither a Rust implementation nor provider truth, tax/recognition policy,
concurrency, durability, real operator independence or production readiness.

allocation.allium describes the two receipt branches over integers, under explicit
nonnegative inputs. It is checked by the pinned Allium parser, not represented as a
finite Bend theorem. Mapping to Lean is reviewed correspondence, not a mechanical
refinement. Existing Unimatrix mathematical-admission and exact-input-binding models
remain applicable and unchanged.

The hosted producer must reject admitted proofs, invented axioms, weakened registered
statements and a mismatched expected package. Native replay must be fresh, report
confirmed cleanup and keep implementation/specification dimensions not evaluated.
Full proof terms, tool identities, requests and replay evidence remain on the hosted
runner. Only an allowlisted bundle/source/licence inventory is suitable for consumers;
received reports must never be presented as locally reproduced mathematics.

Source licence: MIT. Exported Lean/Std definitions retain Apache-2.0 attribution;
portable package licensing remains MIT AND Apache-2.0. Retain both notices.

Hosted native qualification on source 2c3fd89e2ed0ec62c1c2d8ac1d56abc8b59cb6fc
passed in https://github.com/abakuc/unimatrix/actions/runs/49365964310, including
incomplete, unapproved-axiom, weakened-statement and wrong-package controls. The
candidate identity is frozen as
`umx:1:package:sha256:ff1fc9c9251842c5ee0f0c0cb65b9dba9bc11cb5fbd5826f836ab3ef9b61399e`.
Publication remains pending exact-main qualification and the existing protected-source
owner gate. `publish_finance` has a separate explicit generic source/licence allowlist;
it cannot publish arbitrary runner artifacts or private consumer data.
