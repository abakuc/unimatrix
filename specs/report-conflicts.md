# Authenticated report claim inspection

`reports inspect --request REQUEST --reports REPORTS` uses the existing bounded
report transport (at most 64 DSSE envelopes, 12 MiB transport) and an independently
selected seven-identifier request. Every envelope must pass strict signature and
exact input binding before inspection. Supplied transport keys authenticate claims;
they do not establish trusted operators. Use provenance policy evaluation separately.

The deterministic inspection accepts only private SignatureCheckedReport values,
rechecks the selected request, and parses the five required result dimensions:
integrity, mathematical, specification, implementation and empirical. Known claim
values are passed, failed, inconclusive, not_evaluated, restricted and reproduced.
Unknown or duplicate result fields/values and missing dimensions fail explicitly;
other native-report metadata stays an uninterpreted signed claim. This deliberately
does not validate full native execution-report semantics. A supported vocabulary
does not make a particular dimension/value combination a valid execution result.

Output retains one record per input position, including key, exact signed payload
digest and parsed claims. Duplicate reports are retained as observations, not extra
votes. For each dimension, the sorted distinct claims yield no_claims (empty input),
one_claim or differing_claims. A single differing dimension makes the overall
inspection differing_claims; an empty input gives no_reports. Never hide a failure
because more reports claim success. Permuting inputs only permutes retained records;
distinct claim sets remain identical. No original file is modified or deleted.

The output reports execution not_performed and all actual verification dimensions
not_evaluated. Claimed outcomes appear only under the explicit inspection object.
Exit 5 indicates differing claims, 0 successful inspection without differences,
2 invalid input/signature/binding/claim format, and 4 local I/O failure. Exit 0 for
an empty input does not mean any verification occurred or policy was satisfied.

This is discrepancy discovery for exactly bound inputs, not mathematical adjudication,
operator-independent conflict resolution or a network service. Different environments,
limits or checker defects can explain differences even when the seven IDs match.
Those metadata and execution facts are not established here. Reports for different
toolchains, policies, statements or other bound inputs fail the shared request check
instead of being compared as equivalent. Preserve original envelopes for investigation
and request separately operated reproduction where authorised; no majority rule,
automatic retry, public disclosure or fresh reproduction is introduced.

The Allium projection requires authenticated, bound and parsed adapter facts for
inspection admission and never admits mathematics. Three removed-guard controls
must fail. This does not prove cryptography, parser correctness, Rust refinement
or completeness of the result vocabulary. Implementation and independent Node
signer conformance are separate qualification evidence.
