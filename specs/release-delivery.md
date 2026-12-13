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
