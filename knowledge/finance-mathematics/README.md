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
identities frozen in packages.json; publication requires exact-source qualification
and the existing owner publication gate. The explicit publish_mathematics dispatch
reuses that gate for three separately named immutable public releases. It checks
each frozen package and exact source/asset inventory before creating a draft and
verifying uploaded digests. A discovery or PR receipt cannot authorise publication.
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

Hosted run 49510410200 at 3a36f05f96a1f267850c629c2523d099ea58666d passed
all three families, including fresh offline replays and negative controls. The
proportional proof uses explicit induction equations to keep its exported closure
within the existing object limit. No object bound, axiom policy or checker changed.
These are mathematical candidate receipts, not published-release or application
conformance claims. Publication status must be established from the release itself.

Publication controller alignment: the finance gate pins docs main
782488497f31927a47cc54c504400b37ec2badcf. Compared with its previous
805fdc6fa26f3fc0941513c1dc07cfafdf3b2b77 pin, the protected Unimatrix
workflow, required manifest and ci/go-qualify coordinator bytes are unchanged.
This explicit controller repin changes no owner identity, evaluator/kernel digest,
mandatory model count, exact-source binding, isolation or security requirement.
The new exact-main candidate still requires its own protected receipt.

All three immutable releases were published from exact main 3411bde on hosted run
49524822958 after exact-source qualification, 28 protected models and security checks.
Maintained package descriptors and consumer instructions are in the sibling
finance-proportional, finance-invoice and finance-commission directories. Their source
bytes are unchanged from publication. This directory retains the shared producer
source; the catalogue selects each family separately. Application refinement remains
not evaluated.
