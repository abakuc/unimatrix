# Explicit checker input binding

Status: implementation contract for deterministic input selection, not mathematical
verification. Refines the externally derived binding fact in
allium/local-verification.allium without changing its admission transition.

A future checker receives one explicit expected package, proof, statement, policy,
configuration, dependency descriptor and toolchain descriptor identity. These are
caller-selected requirements, not values inferred as trusted from the package.
An integrity-checked bundle alone does not establish applicability or acceptance.

Selection checks the expected package identity, proof and statement membership in
the root manifest, and exact policy/environment identities. Every selected object
must be available in the already validated closure. Any mismatch fails before
execution. Parent membership cannot substitute for root membership. Selection is
pure, performs no I/O and never constructs a mathematical success result.

A successful BoundCheckInputs holds immutable borrowed artifacts with private
fields. It cannot be deserialized or constructed with unchecked public fields.
The Rust lifetime binds those bytes to the checked bundle. Public expected-input
records are requirements only; constructing one grants no qualification.

A bound toolchain descriptor is still data. Selection does not validate the installed
checker, resolve command paths, inspect axioms, establish theorem equivalence or
execute a proof. A runtime adapter must separately validate its approved executable,
isolation and resource limits, and compare the actual theorem under the bound policy.
No untrusted configuration field may choose an executable or disable a check.

Conformance must reject each independently changed expected identity, including a
proof or statement present only in a parent. Preserve original bundle bytes across
selection, expose exactly the requested payloads, and demonstrate that unchecked
construction of BoundCheckInputs fails compilation. The finite model proof remains
conditional on real adapters deriving all required facts; this selection API alone
does not satisfy that model's checker, statement or axiom preconditions.
