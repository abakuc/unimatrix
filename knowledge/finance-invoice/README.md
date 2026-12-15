# Whole-invoice rounding arithmetic

Ceiling at the invoice boundary has bounded rounding excess and preserves supplied net and tax components.

[Immutable release and proof bundle](https://github.com/abakuc/unimatrix/releases/tag/knowledge-finance-invoice-v0.1.0) · [Publication replay](https://github.com/abakuc/unimatrix/actions/runs/49524822958)

The exact package, inventory and source identities are in package.json. The shared
Finance.lean source contains all three families; this package exports only the
theorems listed in its descriptor and their transitive dependencies. Original
sources are MIT; exported Lean/Std definitions retain Apache-2.0 attribution.

Select `finance-invoice` through the pinned [verification action](../../actions/verify/README.md)
or independently use the released standalone verifier and exact request. Receiving
the bundle is not reproducing it. Application correctness and specification mapping
remain not evaluated; the finite Allium parser projection is not a Bend proof.

Assumptions and limits:

- Amounts are natural numbers in one common unit.
- The external minor-unit quantum is positive.
- Net and tax components are already supplied; no tax or revenue-recognition policy is selected.
- Application authority, bounded parsing, overflow, provenance, atomicity and implementation refinement remain separate obligations.
