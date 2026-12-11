# Lean exported-proof preflight

Status: implementation contract; preflight is not mathematical verification.
Refines input preparation under local-verification.allium. Its admission model,
external-fact assumptions and five negative controls remain unchanged.

The CLI accepts `prepare-check --offline BUNDLE --request REQUEST`. REQUEST is an
untrusted, bounded 4096-byte JSON object containing exactly package, proof,
statement, policy, configuration, dependencies and toolchain typed identifiers.
All fields are required; duplicate/unknown fields and wrong identifier kinds fail.
Bind them using the existing root input selection before interpreting policy bytes.
Operators must independently choose these requirements; copying them from an
untrusted package does not establish applicability or approval.

The selected policy has exactly schema, theorem_names and permitted_axioms.
Schema must be `unimatrix.lean-export-policy.v1`; payload bound is 16384 bytes.
Require 1–64 sorted unique theorem names, each at most 256 ASCII bytes with dotted
segments beginning in a letter or underscore, followed by letters, digits,
underscores or apostrophes. This intentionally restricted profile does not support
every Lean identifier. Reject empty segments, unsupported syntax and duplicates.

Permitted axioms are an explicitly supplied sorted unique subset (possibly empty)
of Classical.choice, Quot.sound and propext. The caller may require fewer axioms.
This bounded profile never permits sorryAx or contributor-invented assumptions.
Actual transitive axiom checking remains the checker adapter's responsibility.
No omitted/default axiom policy is accepted. New foundational axiom support requires
an explicit profile change, not silent fallback.

Generate the upstream comparator configuration from validated fields with fixed
Challenge and Solution module names. There are no executable paths, external kernel
commands, build flags, definition-hole overrides or sandbox-disabling options.
Unknown policy fields fail, including external_kernels. Bound configuration,
dependency and toolchain artifacts remain opaque inputs; preflight does not certify
their semantics or any installed tool. It does not execute source, export proof terms,
inspect proof terms, create files or contact the network.

Output identifies every expected input, the comparator configuration, and
mathematical=not_evaluated with execution=not_performed. Exit 0 means preparation
only; existing verify --require-mathematical remains checker_unavailable. Invalid
request/policy/binding exits 2; local I/O errors exit 4. A successful plan cannot be
deserialized or publicly constructed with unchecked fields.

Qualification: malformed/oversized/duplicate/unknown policy and request fields,
empty requirements, unsupported schema, invalid names, sorryAx/custom axioms,
command-injection fields, each binding mismatch, deterministic fixed configuration,
CLI machine output and network-disabled operation. Run reviewed exported proof
fixtures using the generated config remotely; keep that external research result
separate from preflight success and production sandbox qualification.
