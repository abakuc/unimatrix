# Portable WASM verification increment plan

Reuse deterministic core, attestation, provenance policy and Merkle validation.
Add a small wasm adapter crate with wasm-bindgen pinned 0.2.130 (upstream tag
Cargo.toml declares MSRV 1.81; qualify with existing Rust 1.85.1).
Source: https://github.com/wasm-bindgen/wasm-bindgen/blob/0.2.130/Cargo.toml
Bindings CLI must match 0.2.130 exactly; build with separately pinned qualification
toolchain if needed. No local builds/downloads. Commit remote-generated Cargo.lock
before any success claim. Respect third-party MIT OR Apache licensing independently
of Unimatrix's MIT licence; cargo-deny/audit remain required.

Expose object identity, bundle integrity with explicit expected ID, report signature
and exact expected inputs, provenance policy with explicit time, and Merkle inclusion/
consistency with explicit roots. No signing, random generation, clocks, networking,
filesystem, Lean or ambient trust roots. Qualified states never deserialize.

Use byte arrays for untrusted JSON and artifacts; keep existing byte/count limits.
Large u64 times/sizes cross JavaScript as decimal strings to avoid float rounding.
Return structured JSON with separate dimensions and explicit verifier version.
Macro-generated bindings are part of TCB; first-party Rust still forbids unsafe.

Qualify native and WASM on shared language-independent vectors: object identity,
malformed packages, exact bindings/signatures, operator duplicates/revocations,
Merkle malformed paths/root mismatches and maximum integers. Node/OpenSSL and Go
remain independent oracle implementations. Actual headless Chrome execution should
run offline with a loopback-only server inside network namespace, not just compile.
Report browser/bindings/compiler/binary digests and retain downloadable .wasm and JS
artifacts remotely. No production UI/service deployment in this increment.

Threat model: same server can replace page/verifier/roots; downloadable artifacts
and independently selected roots reduce dependence but no trustless claim. Signed
release provenance/reproducibility remain later release obligations. Browser math
is not implemented. Integrate Holodeck through its existing architecture later;
reference conformance page is a rig, not a competing frontend.

The `verify(Uint8Array)` export returns JSON text. Required schema fields are
selected by operation: identity(kind, bytes_base64, profile); bundle(bundle_base64,
expected); signature(envelope_base64, expected, key); provenance(policy, reports,
expected, at); inclusion(leaf_base64, index, size, root, path); consistency(first_size,
second_size, first_root, second_root, path). `expected` is the seven-ID request for
signature/provenance and a package ID for bundle. Policy and reports are exact JSON
text strings; never parse and reserialize them in JavaScript before verification.
Paths contain hash strings. All fields are required; unknown and duplicate fields
fail. Binary fields use padded standard base64, except DSSE transport retains its
existing permitted base64 variants. Profile is 1 or 2; no implicit downgrade.

Maximum input is 24 MiB. Existing inner limits remain mandatory. JS hosts must cap
input bytes before crossing the binding, since WASM argument transfer itself copies
memory before Rust can inspect length. The trusted browser/allocator and generated
bindings remain outside Rust input-parser guarantees. u64 inputs and output tree
sizes/evaluation times are decimal strings; never convert through JS Number.

All results identify schema and verifier version, checked/rejected outcome, stable
errors and distinct verification dimensions. A checked provenance operation can
contain threshold_not_met: it means evaluation completed, not acceptance. The
loader/verifier digest is a separate artifact property, not self-attestation.

Applicable Allium contracts are local-verification (integrity/mathematics separation),
report-provenance, operator-provenance and merkle-verification. The portable admission
projection additionally requires validated decoding and the applicable underlying
check before exposing a checked result. Its guards are adapter facts, not a proof
of wasm-bindgen, JavaScript, browsers, Rust or cryptographic primitives.

The additive `checkpoint` operation takes envelope_base64, log and key. It validates
the checkpoint signature, canonical payload and explicit log binding, returning size
as a decimal string and consistency as not evaluated. See signed-checkpoints.md.
Older adapters reject the unknown operation rather than interpreting it as a report.

The additive witness operation takes request (exact witness-request JSON text),
envelope_base64 and key. It reproduces the anchored checkpoint relationship before
validating the witness signature. No persistent observation or global consistency
is inferred; see checkpoint-witness.md.

The additive disclosure operation takes bundle_base64, expected (package ID) and
review (exact supplied review JSON text). It revalidates the entire bundle against
the selected ID, then applies disclosure-coverage.md to the full closure. Its
checked result means comparison completed, including restrictions_reported or
review_incomplete; it is never an approval. The evaluation contains the canonical
review EvidenceId, package, object_count, restricted and unreviewed counts and
finding. All counts are bounded by 257 and fit JavaScript integers exactly.
Reviewer authentication, authorisation and licensing rights remain not_evaluated;
publication remains not_performed. No sensitive review data is sent by the verifier,
but its embedding page can access inputs and must be independently trusted. This
operation creates no files and works without the Linux private-output adapter.

The disclosure-coverage and portable-admission Allium projections both apply;
the existing guards and negative controls remain unchanged. Shared vectors must
include an independently constructed fork, parent coverage, canonical review hash,
restricted/unreviewed outcomes, missing/duplicate/extra objects, stale binding,
malformed fields, limit rejection and an invalid bundle despite a cleared review.
Run these through native, Node WASM and actual browser implementations. Passing
conformance is implementation evidence, not formal refinement of either model.
