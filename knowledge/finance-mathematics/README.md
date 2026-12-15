# Conditional finance arithmetic candidates

Generic independently authored MIT proofs, split into proportional allocation,
whole-invoice rounding and bounded commission packages to respect the unchanged
4 MiB per-object and 16 MiB bundle bounds. Lean/Std exported definitions retain
Apache-2.0 attribution. No private application source or business terms are included.

The source is checked with the pinned Lean comparator, including incomplete proof,
invented axiom and weakened-statement controls. Each family exports only its named
statements and a shared false-statement control. They are independent generic
packages: no unrelated integer ledger theorem is included in their export. Every package must pass fresh native offline replay twice and
reject a mismatched package request. A successful discovery run establishes candidate
identities; publication requires separate frozen metadata, exact-source qualification
and the existing owner publication gate. No publisher consumes these candidate paths.
The existing finance-allocation v0.1.0 source, producer and release remain unchanged.

Amounts are unbounded natural numbers in one common unit. Proportional floors have
sum at most total when summed weights are positive; assigning exactly the remaining
units conserves total. This does not prove Hamilton ranking or the number of recipients
eligible for a residual bonus. Invoice rounding uses a positive unit, rounds upwards
and bounds the increment below one unit. Whole-invoice conservation assumes already
supplied net/tax values; it chooses no tax or recognition policy. Commission conserves
received funds when its explicit rate is at most its positive denominator.

The Allium source projects conditional residual conservation only. Its parser check
is not Bend proof or mechanical refinement. Numeric parsing, overflow, business
approval, receipt authenticity, implementation correspondence, journal admission,
concurrency and production operation remain consumer obligations. Receiving a package
or report never means the recipient has independently reproduced its mathematics.

The candidate defines its natural-number list sum by explicit recursion; each family
retains the complete transitive theorem closure and the unchanged foundational roots.
Family failures are collected independently, but any failure still fails the job.
