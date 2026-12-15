# Proportional allocation arithmetic

Proportional floor shares are bounded by the total; allocating the exact residual conserves the total.

[Immutable release and proof bundle](https://github.com/abakuc/unimatrix/releases/tag/knowledge-finance-proportional-v0.1.0) · [Publication replay](https://github.com/abakuc/unimatrix/actions/runs/49524822958)

The exact package, inventory and source identities are in package.json. The shared
Finance.lean source contains all three families; this package exports only the
theorems listed in its descriptor and their transitive dependencies. Original
sources are MIT; exported Lean/Std definitions retain Apache-2.0 attribution.

Select `finance-proportional` through the pinned [verification action](../../actions/verify/README.md)
or independently use the released standalone verifier and exact request. Receiving
the bundle is not reproducing it. Application correctness and specification mapping
remain not evaluated; the finite Allium parser projection is not a Bend proof.

Assumptions and limits:

- Amounts and weights are natural numbers in one common unit.
- The sum of weights is positive.
- Residual allocation must distribute exactly the remaining units; Hamilton ranking is not proved.
- Application authority, bounded parsing, overflow, provenance, atomicity and implementation refinement remain separate obligations.
