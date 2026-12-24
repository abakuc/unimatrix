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

## Refund followed by correction

The [EUR programme](https://github.com/abakuc/latinum/blob/723fe7d237d2498748539045ef444d4ab3bf0884/comparison/team.cjs)
splits 100,000,000 integer units into 98,000,000 for the beneficiary and
2,000,000 in fees. After returning 1,000, the correction returns 97,999,000
plus the fee. Returning the original gross again would over-credit escrow.

The general identity assumes the refund fits the beneficiary leg and both
legs use the same currency and scale. It proves conservation for these amounts.
Posting order, authority, persistence and duplicate prevention require separate
implementation evidence.

## Market conservation

[Market.lean](Market.lean) uses the same pinned parent for the
[scale-seven rules](https://github.com/abakuc/ferenginar/blob/0b5a976ede7f9aada280cec5b5e789acd3e96cdb/specs/market.md).
After issuance, count returned funds in the treasury as available tokens.
There are at most four billion across these nonnegative holdings. This
differs from the signed accounting view by the constant issuance liability.
Assume a single asset, exact natural amounts, distinct parties, affordable
payments and at most 10004 events each at most one billion units. The
negative example drops affordability. The native replay authenticates
finance-allocation 0.1.0 separately from the local consumer theorems.
The caller reads registration.json and retains the reference for 30 days.
Neither proves implementation, observed events or authorisation.
