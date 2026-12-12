# Supplementary Rust verification evaluation

Status: documentation review on 2026-12-12, not an executed feasibility result or a
new release gate. The existing Aeneas pilot is the only implementation-semantics
experiment currently qualified in this repository. Its [scope](../../verification/aeneas/QUALIFICATION.md)
distinguishes translation, generated-function proofs and executable refinement.
Bend/Lean remains the established formal ecosystem; none of the following becomes
an additional customer-facing primitive.

| Tool | Potential contribution | Cost and boundary | Current decision |
|---|---|---|---|
| Aeneas | Reason about supported Rust translated into Lean, sharing Bend's underlying proof ecosystem | Pinned Charon/nightly/backend dependencies; unsupported constructs and compiler-equivalence gaps remain | Continue small deterministic functions after the ledger pilot |
| Verus | Deductive functional properties with explicit Rust-oriented specifications and SMT proof obligations | Annotation/proof maintenance and another verifier/solver trust chain; supported Rust subset must be tested | Defer adoption; consider a bounded relationship or policy kernel if Aeneas cannot handle its implementation |
| Kani | Counterexamples and safety/correctness checks on actual Rust harness inputs, including integer boundaries | State-space/resource cost, harness assumptions and unwind completeness must be explicit | Best supplementary experiment candidate for small parser arithmetic or ledger error branches; no gate adopted |
| Creusot | Deductive checking through annotated Rust and Why3 | Additional translation, logic/backend and installation maintenance; no established project-specific toolchain compatibility | Defer while Aeneas serves the Lean integration objective |

[Verus's overview](https://verus-lang.github.io/verus/guide/) describes specifications
and proofs expressed through extended Rust syntax and verification conditions for
SMT solving. It explicitly does not aim to support all Rust features/libraries or
verify Rust/LLVM itself. That makes a selected-function experiment plausible, not
proof that the entire current Cargo workspace can be verified. A standalone annotated
rewrite would need an explicit relation to the shipped source before it could qualify
that source.

[Kani's guide](https://model-checking.github.io/kani/) describes safety checks,
assertions and proof harnesses. Its [loop-unwinding guidance](https://model-checking.github.io/kani/tutorial-loop-unwinding.html)
explains that insufficient unwind bounds leave checks undetermined and that a result
for a bounded input size does not cover larger sizes. A proposed ledger harness
should retain full u64 domains where tractable and state any reduction explicitly.
A parser harness must report its input-size limit; success at a small bound cannot
be relabelled as safety for every accepted 16 MiB bundle.

[Creusot's upstream documentation](https://github.com/creusot-rs/creusot) describes
translation to Coma in the Why3 platform and annotations for stronger functional
properties. This is a separate proof/tool maintenance path, not a Lean backend
substitute already tested here. Its tool and dependency licences need a separate
review before redistribution; no dependency is added by this evaluation.

## Admission criteria for an experiment

Before adding a workflow, select an immutable tool/source revision, its required
Rust compiler, solver/backend versions and archive digests. Review licences and
execution privileges. Keep tools and generated evidence on the remote runner.
No compiler version from this documentation review is a compatibility pin.

Use the shipped function or exactly identified common source. State preconditions,
postconditions, input bounds and external models; prohibit unexplained assumptions
that remove the failure being investigated. Record unsupported operations, stubs,
contracts and solver/resource limits. A timeout or unsupported translation is
inconclusive, not a successful proof.

Require at least one freshly compiled source mutation that violates the target
property and is detected. For Kani, retain unwinding assertions and classify
counterexamples separately from insufficient bounds. For deductive tools, retain
all generated obligations and any trusted/external specifications. Do not substitute
a hand-written abstract model and call it an implementation proof.

Compare maintenance and assurance with the existing Rust tests, bounded fuzzing,
Bend model and Aeneas pilot. Adopt a second tool only when the experiment demonstrates
a useful additional property at an acceptable ongoing cost. An annotation-only demo
or successful tool installation does not satisfy this criterion.

Results must identify function/source, actual compiler/tool inputs, property and
assumptions, pass/failure/inconclusive outcome, negative-control result, limits and
artifact digests. Claims remain scoped to that evidence. No tool here establishes
OS isolation, cryptographic hardness, operator independence or complete system
correctness by itself.
