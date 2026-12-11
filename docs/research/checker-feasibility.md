# Checker boundary investigation

Status: research, inspected 2026-12-11. No checker adapter or Aeneas translation
has been qualified by this report. The integrity CLI still fails a request for
mathematical verification with checker_unavailable.

Lean's [validation guidance](https://lean-lang.org/doc/reference/latest/ValidatingProofs/)
distinguishes checking a proof from establishing that its statement is the intended
one. It recommends comparator for potentially malicious submissions: compare the
registered challenge and transitive definitions, inspect permitted axioms, isolate
elaboration and check exported proofs outside that execution environment. Those
components and the sandbox remain trust assumptions. Successful compilation and a
printed axiom list alone do not meet this threat model.

The existing finite-model evaluator uses Lean 4.34.0. Inspection of that release's
source tree finds LeanChecker and its adversarial tests, but does not establish
availability of the comparator described by the latest manual. The latest stable
release observed was 4.36.0; latest documentation can describe newer features.
Do not silently change the protected evaluator or claim that current documentation
qualifies a pinned older toolchain. A dedicated remote capability probe must inspect
actual commands, exports and negative controls before selecting an adapter.

The [Aeneas setup](https://github.com/AeneasVerif/aeneas/blob/0a8562fa5bf989a4ecfd7d89af51f6b70509142b/README.md)
uses Charon extraction followed by functional translation and separate backend
proofs. At that inspected revision:

- Aeneas: 0a8562fa5bf989a4ecfd7d89af51f6b70509142b.
- Required Charon: 3f69bd9f4c823f77943875ae377a43b7e2c3117a.
- Lean backend: leanprover/lean4:v4.36.0.
- Charon Rust: nightly-2026-11-25, with compiler development components.
- Application compiler remains Rust 1.85.1, edition 2024.

These are research input identities, not an adopted release toolchain. Translation
under the extractor's nightly is not proof about every behavior of the application's
pinned compiler. Start with a small pure function; retain source, LLBC, generated
Lean, external models and proof obligations as run artifacts. Record unsupported
constructs explicitly. A successful translation is not a theorem or a refinement
proof. No local tool installation or large checkout is needed.

Next qualification packet: select a pinned checker candidate; inventory its actual
capabilities remotely; test original versus weakened statements, sorry, added axioms,
forged output, modified dependencies and resource limits; demonstrate offline replay
with preserved toolchains. Keep environment failure distinct from invalid proof.
Do not expose public execution until the sandbox threat model and controls qualify.

Initial probe runs 48782196155 and 48782412176 did not have the dependency manifest
required by comparator. Run 48782638213 generated that manifest without compiling
proofs, but Ubuntu 24.04 then denied Bubblewrap's UID namespace setup for every
fixture. These are infrastructure failures, including the valid fixture; they are
not evidence that incomplete or weakened proofs were rejected mathematically.
The next probe selects Ubuntu 22.04 while retaining comparator's sandbox. It must
not use the no-sandbox flag or disable host security controls to turn green.
