# Reuse a proof for Latinum

[Latinum lessons 026 and 031–033](https://github.com/abakuc/latinum/tree/e11728e977228bebbaf4fba1dc69900d01c3b215/specs/tigerlings)
exercise partial captures and limits. [Latinum.lean](Latinum.lean) imports
[finance-allocation 0.1.0](../../knowledge/finance-allocation/package.json).
The source hash is checked before compilation. The existing package identity
and statements stay unchanged. These new consumer theorems live in this example.

* For one reservation of 70, capture 25 and return 45. Apply
  release_preserves_exposure with capture as the amount removed from the hold.
  Capturing 71 violates the premise. Natural subtraction alone cannot enforce it.
* Set other to the sum of unrelated holds in one unit. Admission bounds the
  combined exposure. Resolving the new reservation for at most its requested
  amount leaves spent plus capture plus other within the original limit.
  For a 12-unit budget the last 12 fit and 13 do not.

Run the [source check](../../.github/workflows/latinum.yml) with Lean 4.34.0.
It also requires a false conservation claim to fail. For native package replay
see the [consumer workflow](../../.github/workflows/finance-consumer.yml).
The [engine comparisons](https://github.com/abakuc/latinum/tree/e11728e977228bebbaf4fba1dc69900d01c3b215/conformance/lessons)
and [OCAF](https://github.com/abakuc/ocaf) assess different questions.
These proofs assume exact natural numbers, consistent units and truthful admission.
They establish no atomicity, timing, machine arithmetic, recovery or implementation refinement.
