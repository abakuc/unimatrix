# Standalone release delivery

A release inventory authenticates selected downloadable files. It is not evidence
of build reproducibility, mathematical validity, legal redistribution rights or
release authority. Deployment authorisation and protected qualification remain
separate from signature validation. Rehearsals use public test keys only.

The fixed JSON profile has fields assets, schema, source, version, in that order.
Schema is unimatrix.release.v1. source is a lower-case 40-hex Git commit identity;
this is a signed source claim, not a SHA-256 artifact digest or proof of provenance.
version is 1..64 ASCII alphanumeric/dot/underscore/hyphen characters, beginning
alphanumeric. The 1..64 assets are uniquely sorted by name. Each asset has fields
name, role, sha256, size in that order. Names are 1..128 characters under the same
ASCII rule, single basenames only. Roles are native_linux_x86_64, browser_wasm,
source_archive or metadata. Digests use sha256:<64 lowerhex>, sizes are exact
integers up to 512 MiB. The manifest is at most 64 KiB. Unknown/duplicate fields,
unsupported roles/schema/algorithms, traversal names and invalid bounds fail.

Signing normalizes validated input to the fixed profile and uses the existing
strict Ed25519 DSSE envelope with payload type application/vnd.unimatrix.release.v1+json.
Verification requires canonical signed bytes, an independently supplied public key,
source and version. Never select trust from an envelope's key hint or from a key
bundled with the same untrusted download. No expiry or revocation policy is implied;
callers must choose current trusted keys and exact expected revisions externally.
The inventory EvidenceId hashes its canonical bytes under the existing evidence
domain. Other DSSE payload types cannot substitute for a release inventory.

`release sign MANIFEST --key SEED_FILE --output NEW_ENVELOPE` reuses existing private
Linux signing-key checks, zeroisation and exclusive output. It signs an inventory
claim and does not inspect the files or publish a release.

`release verify ENVELOPE --source COMMIT --version VERSION --public-key KEY_FILE
--directory ASSETS` authenticates and binds the inventory before reading files.
The Linux adapter requires a real directory containing exactly the listed basenames;
no extra entries, symlinks, directories, devices or multiply linked asset files.
It streams bounded file reads, checks size and SHA-256 and checks metadata stability.
Use operator-controlled quiescent directory ancestors; this is not a race-proof
filesystem capability or protection against a compromised host. It does not execute,
extract, install or modify any asset. Other platforms fail explicitly. Invalid
input/signatures/assets return 2, unsupported host 3 and I/O errors 4.

A successful result reports release signature and asset integrity separately,
source/version/inventory identity and checked file count; release authorisation,
build reproducibility, mathematics and execution remain unevaluated/not performed.
Consumers must bootstrap with an independently trusted verifier, or an independently
obtained public key and independent DSSE implementation. A verifier cannot certify
its own downloaded binary merely by running itself.

Remote packaging must retain native/WASM files, exact source, licence/notices,
dependency/environment inventories and hashes. Test both signature directions with
Node/OpenSSL, altered assets/signatures/keys, wrong source/version, malformed profiles,
missing/extra assets, path/symlink/hardlink rejection and private output no-clobber.
Rehearsal signatures must be labelled test-only and never create release trust roots.
A real publication requires the qualified exact packet and authorised signing identity.
Artifacts retain their actual expiry; packaging does not establish durable retention.

The Allium projection requires authenticated inventory, expected binding and checked
assets before admission, and never admits mathematical correctness. Its three
removed guards must fail. It assumes parser, cryptography and filesystem facts;
implementation conformance, host isolation and release authority are separate.

## Owner-authorised standalone publication

The main-branch-only publication workflow is an optional Abakuc release adapter,
not a runtime dependency. The owner has authorised autonomous deployment. This
bootstrap adapter binds that authority to GitHub actor ID 85080 and a selected exact
source/run/version/receipt packet; it is disclosed self-review, not independent
approval. The release environment restricts secrets to main. No builds or downloaded
executables run in the signing job. The signing seed is supplied only to its signing
step; the upload token is supplied only to admission/download/publication steps.

Admission requires a successful main push candidate artifact and latest successful
exact-source integrity, portable, fuzz, checker and dependency-inventory runs, plus
successful named security analyses. The owner/coordinator must inspect the original
protected receipt before dispatch. The workflow validates its candidate, controller,
evaluator, manifest identities, model count, checked result and confirmed cleanup.
Its token cannot independently retrieve the private controller evidence: authenticity
of that supplied original receipt is an explicit owner approval assumption. Never
substitute a fabricated or merely planned receipt, or label this a second proof run.

The remote artifact is digest checked, bounded and safely extracted without invoking
its contents. The trusted source verifier rechecks the test-signed inventory before
production signing. The production key must match the separately recorded public
key. The exact qualification packet is added as a signed metadata asset. Publication
creates a new draft release with the selected prerelease flag, verifies every uploaded asset's size and SHA-256,
then makes it public. Existing releases/tags are refused rather than overwritten;
a failed partial upload leaves a draft for inspection. Releases are limited to the
0.1.0-alpha.N, 0.1.0-rc.N and final 0.1.0, with the supported scope in docs/compatibility.md. No 1.0 release is admitted.

This supplies a remote copy outside Actions' 30-day retention, not an independent
mirror or a guarantee of indefinite GitHub availability. Offline consumers require
no GitHub account once files, trusted keys and required toolchains are retained.
The finite publication model requires owner authority, qualified packet and checked
assets before publication. It does not prove GitHub authentication or API behavior.

Draft discovery must use the authenticated release listing and immutable numeric
release ID, because a tag lookup may not resolve an unpublished draft. Require a
unique tag and exact source, draft and prerelease flags before digest comparison.
A coordinator may recover an already uploaded exact draft after checking its signed
inventory against the original signing receipt and every GitHub asset digest/size.
Recovery must not upload replacements, change the source, or omit qualification.
Keep the failed workflow visible; manual recovery is not a successful workflow run.


## Preserved generic proof examples

Release packaging includes original and forked portable generic ledger packages,
exact seven-input requests, MIT attribution, reproduction instructions and scoped
historical native results. This is an explicit addition to the release producer:
checker qualification curates an allowlisted artifact after successful real replay;
the candidate runner retrieves the latest successful exact-source checker run and
binds its artifact name, attempt, digest and reported source/run. No signing keys,
worker directories, private publication records or unbounded evidence are copied.

The downloader rejects extra/missing/duplicate or nonregular archive entries,
traversal, source substitution, modified bytes and bounded-size violations. Candidate
packaging independently rechecks portable integrity with the built CLI. It does not
claim to reproduce mathematical checking merely by reading the original report.
The signed release inventory covers every example byte and provenance record.
Existing protected release admission and signing authority remain unchanged.

The examples become account-free downloadable release assets, outside Actions'
30-day retention. That is not independent preservation or indefinite hosting.
Full offline mathematics still requires separately retained approved Lean, sandbox
and host supervision; the download does not silently install or approve those tools.

## Required qualification scheduling

Every push path that schedules a release candidate must also schedule its checker,
portable, fuzz and inventory qualification at that exact source. Common source and
release-workflow paths are explicitly shared in these triggers. Integrity remains
unconditional. A removed common trigger fails implementation conformance; no old
source receipt or manual-dispatch run substitutes for mandatory main-push evidence.
This changes scheduling only. Signing authority, protected proof inputs, negative
controls and release admission requirements are unchanged.

## Public consumer reproduction

A separate disposable runner retrieves a caller-selected exact public version and
source without GitHub or Abakuc credentials. Transport accepts bounded HTTPS only
from GitHub release hosts, at most three redirects, 64 assets, 64 MiB per asset and
128 MiB total. Names must be single safe basenames; duplicate/traversal names,
wrong source/version, missing/truncated bytes or unsafe redirects fail closed.
Downloaded metadata remains untrusted until the existing independently obtained
Node/OpenSSL verifier authenticates the entire inventory with the source-pinned
production public key. Never execute a verifier supplied by that download.

Only after authentication may the consumer execute the released CLI. It reproduces
the original and fork proofs using the separately checksum-pinned Lean/Bubblewrap
tools and existing Linux supervisor with network disabled. Require all seven inputs,
fresh execution IDs, accepted mathematical results and confirmed cleanup; historical
release reports cannot satisfy these checks. Retain both original reports and tool
digests remotely. Implementation/specification correctness remain unevaluated.

This same-operator exercise does not establish an independent operator or independent
trust-root acquisition. The source checkout and its public root remain trusted inputs.
Missing public assets or supervisor prerequisites are failures, not passing plans.
There is no new signing, publication, pricing or public execution authority.

## Native platform baseline

Build both native release executables on Ubuntu 22.04, matching the qualified native
proof-replay host. Partition native build-tool caches by that host baseline; do not
restore a newer-distribution executable into the older build environment. Inspect their ELF version requirements and reject missing, private,
unknown or newer-than-2.35 GLIBC requirements before packaging. Retain the observed
requirements in the signed native-platform.json asset. This is an ABI bound, not a
promise that every Linux distribution, kernel, library set or supervisor is supported.
The public consumer replay remains the end-to-end check of the shipped executable.

Alpha.3 was built on Ubuntu 24.04 and its authenticated binary failed to start on the
Ubuntu 22.04 consumer with a missing GLIBC_2.39 symbol version. Preserve that failed
run and the immutable release; do not call it a failed theorem. Corrected binaries
require a new qualified release, followed by a fresh public consumer execution.
Bounded original launch diagnostics belong in run logs as well as retained evidence.

## RC and final admission

All previous source, authority, security and protected proof gates remain mandatory.
Version is bound in admission and rechecked before signing/publication. Alpha and RC
remain GitHub prereleases; final 0.1.0 is a normal release. No tag or asset is rewritten.
Final admission additionally reads an authenticated GitHub RC consumer run and original
job log: require exact main source, public-release workflow, successful reproduction
step, matching run/attempt/source, RC version, anonymous download, two fresh offline
mathematical passes and confirmed cleanup. Missing or ambiguous receipts fail.

The original consumer result includes the authenticated asset inventory excluding only
qualification.json. Before final signing, compare that inventory to the candidate's
validated manifest exactly, including names, roles, sizes and SHA-256. A changed payload
cannot use an older RC result. Release version/signature and qualification metadata may
change. This is owner-authorised same-operator release qualification, not independent
operator approval. The finite final-release projection assumes the adapter has derived
these facts correctly and retains three required removed-guard controls.

The checker workflow retrieves the pinned historical alpha.4 baseline without credentials,
authenticates it with the source-pinned key, and uses the current CLI to validate the old
signed inventory and both packages. It rejects a wrong source and modified artifact,
then freshly replays both historical proof requests offline. Historical results use a
distinct marker and cannot substitute for a public RC consumer result.

The authenticated job-log transport must accept terminal formatting bytes present in
ordinary tool diagnostics. Capture these bytes internally with the GitHub CLI explicit
allow-escape-sequences option; do not render them, strip or rewrite receipt content.
The single exact receipt marker and every source/result binding remain mandatory.
A transport failure remains a failed admission. Conformance includes formatted logs
and removal of the required transport option; it does not establish GitHub availability.

Controller revisions remain exact pins: shared-repository changes require an explicit
review of the immutable difference, recorded under docs/security/controller-pin.md,
a superseded-controller negative control and fresh source-bound qualification.
An unchanged workflow digest supports that review; it does not silently admit a new
controller or substitute for its original protected receipt.

## Generic knowledge publication

The separate conditional-snapshot knowledge release is an explicit publication
adapter, not a software release or commercial consumer pipeline. The existing
release-publication Allium projection applies: authority, qualified exact packet
and checked assets are required facts. Its Bend model does not prove the adapter,
GitHub provenance or disclosure review.

Only owner 85080 on main may explicitly dispatch publication. Require the original
protected receipt for that exact source, the exact controller/evaluator digests,
all component/security gates, and fresh same-run convergence reproduction. The
owner's inspection of the original receipt remains an explicit trust assumption.
The publisher is a separate job; it executes no downloaded proof or asset.

Require the exact nine-file public allowlist, source/license byte comparisons,
bounded regular files, matching per-asset hashes and request/package identity.
Reject extra files, absent attribution, changed inputs and existing immutable tags.
Verify uploaded draft bytes through server-reported digests before public release.
Never mark this knowledge tag as the latest software version. No private consumer
source, evidence, identifiers or logs may be added. The transport inventory is not
a signed verifier attestation. Publication controls in conformance/convergence-
publication.mjs exercise input failures; they do not establish GitHub authenticity.
