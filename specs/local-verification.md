# Local package verification contract candidate

Status: staged implementation contract. The finite projection is
allium/local-verification.allium; its initial valuation and proof manifest travel
with this file. The package format, integrity parser and CLI are implemented under
package-integrity.md; qualification is bound to exact runner candidates. The
mathematical checker adapter and trusted admission reducer remain unimplemented.

## Objective and authority

An unauthenticated local user can verify an explicitly selected immutable package
against an explicitly selected statement and policy, with all required tools and
dependencies local. It performs no publication, signs nothing by default, contacts
no service offline and grants no organisational acceptance implicitly.

Inputs are untrusted bytes, expected package and statement identifiers, policy,
dependency/tool closure and resource limits. Receipts from elsewhere remain supplied
claims. The application must derive validation facts, not accept caller-provided
`verified`, `bound` or `passed` flags as authority.

## Proposed protocol obligations

The initial canonical profile and framing are frozen in ADR 0002.
Identity uses SHA-256 with an explicit algorithm and unambiguous length-delimited
object-type domain. Never hash a package's own ID into its payload. Signatures and
operational publication metadata reference the package externally. Reject unsupported
algorithms; no fallback/downgrade. Identifiers distinguish proof, statement, subject,
policy, manifest and evidence. A digest-shaped string establishes no existence.

The fixed-schema string/array profile defines duplicate rejection, Unicode,
field order, unknown fields, malformed input, maximum bytes/depth/counts and
canonical byte comparison in package-integrity.md. General JCS numeric/extension
support is not implemented; expansion needs a separately qualified profile.

A manifest binds specification, independent statement, proof, dependencies,
toolchain/configuration, subjects, evidence and policy. Knowledge licence metadata
must survive copying. The offline bundle contains the complete required closure;
references to unavailable remote artifacts cannot satisfy it. The first store must
deny replacement under an existing ID, reject path escapes/symlinks, bound reads
and distinguish unavailable content from mismatched bytes. Forking produces a new
package with parent reference; it never mutates or inherits parent's verdict.

The checker adapter pins its executable and dependencies, validates the requested
statement (source equality alone is not logical equivalence), checks the actual
proof and transitive axioms, and records the sandbox and execution identity.
Arbitrary submitted build configuration never selects trusted executables. The
approved axiom policy distinguishes foundational axioms from bypass assumptions.
Do not execute untrusted code in the registry or signing process.

## Observable result

Return separate integrity, mathematical, specification, implementation and empirical
dimensions. Each carries method, exact input/subject/policy/checker/environment,
result, retained output digests and limitations. Successful mathematics alone leaves
implementation and empirical dimensions not evaluated. Signature checking is
provenance, not reproduced execution. A cached result states original execution
identity and that it was reused.

Typed failures: invalid package/digest/signature/proof; statement mismatch; rejected
axioms/policy; missing dependency/trust roots; unsupported toolchain/engine;
unavailable evidence; timeout/resource exhaustion; unauthorised access; inconclusive.
Only checker-established mathematical rejection is a mathematical failure. Exact
CLI exit-code and machine-output schemas for integrity are frozen in
package-integrity.md; failed checks must never return success. Mathematical
verification failures require the future adapter's own qualified result schema.

## Finite scope and invariants

The model is one result admission decision, not a package lifecycle or persisted
history. RecordMathematical requires integrity, statement, axioms, checker and
binding facts all yes. The model stores each fact alongside admitted mathematics.
Reset clears this projection for enumeration only; it is not deletion or revocation
of historical records. Five invariants require each fact when mathematics is yes.
Each removed positive guard must admit a counterexample and fail its Bend theorem.

`integrity`: exact canonical bytes and complete dependency closure validated.
`statement`: actual checked theorem matches the independently expected statement.
`axioms`: inspected transitive inventory satisfies the selected policy.
`checker`: approved procedure actually succeeded; not translation, cached claims,
timeout, missing executable or a contributor-supplied status.
`binding`: result matches exact package/statement/policy/tool/environment inputs.

These are assumed external facts in the model. The model does not establish their
cryptographic authenticity or derivation, unbounded DAG safety, sandboxing,
implementation refinement, semantic specification equivalence or disclosure rights.
Those require implementation tests, additional contracts and independent evidence.

## Planned conformance

Compare every finite model transition with the future Rust reducer; rejected events
must preserve state. Public Rust APIs must accept validated observations, with
private qualified constructors and no deserialisation route into trusted states.
Enumerated Boolean tests are not evidence that real adapters derive the facts.
Include compile-fail API tests only for meaningful authority boundaries.

Protocol controls: changed package/dependency/statement; sorry/unapproved axiom;
wrong subject/policy/checker; fabricated or cached success; duplicate fields; invalid
Unicode/oversized input; unavailable offline closure; unsupported algorithm;
deserialised qualified state. Sandbox and cross-language vectors remain required
before external package execution. See conformance/cases.json for the initial
unexecuted acceptance cases. All 32 mandate adversarial scenarios are tracked in
the backlog, with no blanket pass inferred from this projection.
