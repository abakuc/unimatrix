# Reusable receipt allocation and budget arithmetic

Independently authored generic MIT mathematics; no customer configuration or
private implementation is included. Qualification and publication bind exact source
and package identities, as recorded below and in the release inventory.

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
Published at source `53cff400c55980dc607b7b0e4cf048babe0d6589` after exact-main
qualification and the protected-source owner gate in
https://github.com/abakuc/unimatrix/actions/runs/49376897004.
The release inventory SHA256 is
`036f9c59ea794b1f7e57d4003896bffe9e762ab16496b116bb53650159cd60a5`. `publish_finance` has a separate explicit generic source/licence allowlist;
it cannot publish arbitrary runner artifacts or private consumer data.


To consume a published bundle, retain its request and both licence notices, then
select the package identity independently from the release metadata. With a trusted
Unimatrix CLI:

```sh
unimatrix verify --offline finance-allocation.bundle --expect umx:1:package:sha256:ff1fc9c9251842c5ee0f0c0cb65b9dba9bc11cb5fbd5826f836ab3ef9b61399e
unimatrix verify-lean --offline finance-allocation.bundle --request request.json --installation /path/to/lean-4.36.0-linux --sandbox /path/to/bwrap --sandbox-sha256 APPROVED_BINARY_SHA256 --evidence-directory /path/to/new-evidence
```

The first command checks integrity only. The second requires the supported trusted
Linux supervisor and pinned tools described in the repository's native replay
contract; it must produce fresh accepted mathematics and confirmed cleanup. Check
all expected request identities against the selected package. No Abakuc account or
service is needed for offline replay. Your application's correspondence and external
facts remain your separate obligations; receiving this release is not local replay.

The public verification action accepts `proof: finance-allocation` at a reviewed
immutable action revision containing this catalogue entry. It authenticates the
released verifier, validates the pinned inventory and reproduces native mathematics
on the caller's runner. See [action instructions](../../actions/verify/README.md).
The hosted catalogue-consumer workflow tests that path; it does not establish an
independent external operator or an application's implementation correspondence.

## Version 0.2 candidate

The candidate source adds arbitrary-list proportional floor bounds and remainder
conservation, whole-invoice net/tax sum and final rounding bounds, and explicit
commission conservation when the configured rate is bounded by its denominator.
These statements are pending hosted native replay. The published v0.1.0 identity
and catalogue remain valid only for their original retained release bytes. Do not
claim that v0.1.0 contains these candidate statements. A new frozen package and
publication are required before catalogue promotion. Hamilton remainder ranking,
individual tax calculation, business policy and implementation correspondence remain
separate obligations; the remainder theorem requires exactly the residual number
of single-unit bonuses. No private application source is published.
