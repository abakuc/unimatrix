# Explicit operator-aware provenance policy

This policy evaluates signature provenance only. Satisfying it never establishes a
mathematical claim, implementation correctness, evidence reproduction, freshness or
full organisational acceptance of a proof. Signed reports may themselves describe
failures; their signatures still have provenance. A later mathematical acceptance
policy must inspect those claims and conflicts separately, never vote a false
statement into validity. No signed report or failing claim is deleted here.

Inputs are an independently selected expected seven-object request, a selected
policy, already signature-and-binding-checked reports, and an explicit unsigned
Unix-seconds evaluation time. The pure evaluator performs no I/O, randomness or
clock access. Reports checked against a different expected request cause failure.
Persisted JSON cannot construct signature-checked reports without verification.

Policy schema `unimatrix.report-provenance-policy.v1` has required fixed-order fields:
keys, minimum_operators, revocations, schema, valid_from, valid_until. Key entries
have key, operator, valid_from, valid_until; revocations have effective_at, key.
Windows are half-open [valid_from, valid_until), with valid_from < valid_until.
Times are exact u64 integers, not floats. Keys are `ed25519:<64 lowercase hex>` and
must decode to non-weak valid Ed25519 public keys. Operators are policy-assigned
`operator:<64 lowercase hex>` opaque identifiers, not proofs of legal identity.

At most 128 key authorisations and 128 revocations; each array is strictly sorted
by key and has no duplicate key. One key cannot map to multiple operators. Multiple
keys may map to the same operator for rotation or multiple nodes. Revocations must
refer to listed keys and take effect at the specified evaluation time. Each immutable
policy snapshot preserves its own meaning; evaluating a later snapshot never
rewrites earlier reports or snapshots. There is no network revocation discovery.

The minimum is 1..64 and cannot exceed the number of distinct configured operators.
Accept up to 64 checked report/key pairs. Count distinct authorised operator IDs,
not nodes, signatures, report count or caller-supplied operator claims. Duplicate
reports and multiple active keys for one operator cannot increase that count.
Untrusted, revoked, out-of-window and policy-inactive signers are reported explicitly
and do not count. Unknown signers cannot assign their own operator identity.

Output is a deterministic provenance verdict: satisfied, threshold_not_met or
policy_outside_window, with explicit evaluation time, canonical policy ID, eligible
operator count and sorted per-report eligibility. Identical inputs in any report
order have identical output. Canonical policy bytes use the declared fixed field
order, compact JSON, exact integer decimal representation and sorted key arrays;
unknown/duplicate fields, malformed identifiers, unsupported schemas and invalid
windows fail. Policy ID is the existing domain-separated policy content identity.

`policy evaluate --request REQUEST --policy POLICY --reports REPORTS --at SECONDS`
accepts a bounded JSON array of {key, envelope_base64} entries. Each envelope remains
its exact raw DSSE bytes and is checked with the explicitly supplied public key and
request. Malformed or invalid signatures fail the operation, never count toward a
threshold. DSSE keyid remains an unauthenticated hint. The report transport is capped
at 12 MiB and the policy at 64 KiB. Output always marks mathematical/specification/
implementation/empirical verification not evaluated and execution not performed.
A valid unmet policy returns exit 5; invalid inputs/signatures return 2; I/O returns 4.

Evaluation time scopes key authorisation only; it proves neither when a signature
was created nor that a report is fresh. Historical-time evaluation is not evidence
that a compromised key signed before compromise. Real-world operator independence
is an explicit trust-policy assumption, not inferred from cryptographic identities.

The finite two-operator model demonstrates that two nodes mapped to operator A do
not supply operator B's observation and cannot satisfy the two-operator admission
condition. It is not a refinement proof for arbitrary policy sets or JSON/crypto.
Keep guard-removal controls, actual signature conformance, permutation/duplicate
properties, revocation/window boundaries and implementation evidence distinct.
