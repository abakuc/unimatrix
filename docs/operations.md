# Independent operation and recovery

Status: operator guide for the experimental local CLI. This is not a supported
release, a server deployment, or evidence that recovery after every failure has
been qualified. The owning [preservation](../specs/local-preservation.md),
[retrieval](../specs/remote-retrieval.md) and [native replay](../specs/native-lean-replay.md)
contracts define the implemented boundaries.

## Prepare an independent installation

Select an exact source revision and inspect its qualification records. Keep its
source tree, Cargo.lock, Rust toolchain and dependency sources together. An ordinary
operator can build with `cargo build --release --locked -p unimatrix`; this project’s
development workstation instead delegates builds to remote qualification runners.
An offline build additionally needs all selected dependencies and build tools
available locally. `--locked` prevents lock changes; it does not provide missing
dependencies or authenticate the source checkout.

Retain the resulting executable, its digest, source revision and build environment
record. Current workflow binaries are unsigned candidates. A digest downloaded
alongside a binary detects accidental changes but does not independently authenticate
the publisher. Signed releases, reproducible release builds, SBOM delivery and an
independent release trust channel remain release work.

Use a private Linux account and operator-controlled, quiescent directory ancestors
for storage and output. The filesystem adapters require current-user ownership,
private permissions, regular single-link files and no symlinks at checked paths.
There is no multi-tenant service. HTTPS retrieval additionally trusts the operator’s
OS TLS implementation and certificate store. Offline integrity verification does
not need TLS, a network, an account or an Abakuc service.

For mathematical replay, separately retain the supported Lean installation,
approved Bubblewrap executable, host prerequisites and independently selected
seven-identifier request described in [independent native replay](offline-replay.md).
The bounded bundle contains its declared knowledge closure; it does not embed the
multi-gigabyte native toolchain or supply host supervision. Do not interpret a
complete bundle as a self-contained bootable verification environment.

## Retain and retrieve a package

Obtain the expected package ID through a channel appropriate to the intended
requirement. Choosing both bytes and expected ID from an untrusted contributor
checks internal integrity, not whether it is the theorem you meant to verify.
Replace the uppercase placeholders with independently selected values:

```sh
unimatrix fetch PACKAGE_ID --url HTTPS_URL --output received.bundle
unimatrix verify --offline received.bundle --expect PACKAGE_ID
unimatrix store init ./private-store
unimatrix pin --offline received.bundle --expect PACKAGE_ID --store ./private-store
unimatrix export PACKAGE_ID --store ./private-store --output preserved.bundle
```

Use new output names. Existing output files are refused; a valid existing store
entry is revalidated and reused. Export includes the complete bounded dependency
closure and rechecks its identity. These operations perform no mathematical replay,
signing or publication. Licence metadata is retained; this does not establish
redistribution rights. Keep private material and predictable sensitive identifiers
out of public hosting, log records and support reports.

The fetch command accepts explicit HTTPS URLs without redirects, credentials,
queries, fragments or ambient proxies. `--allow-loopback-http` permits only literal
loopback IP addresses for an explicitly selected local source; it is not a general
plaintext transport override. There is no automatic registry discovery, retry
scheduler or dependency fetching. The same retained bundle works offline after
retrieval, regardless of which authorised host supplied its bytes.

## Backup and restoration

Keep a second authorised copy of each exported complete bundle in independently
managed storage. Keep an inventory of expected package IDs separately from those
bytes. Also retain applicable requests, policies, selected public trust keys,
signed reports, checkpoint envelopes, consistency paths and witness requests.
These external records are not automatically included by package export. Signing
seeds require a separate protected recovery procedure; never put them in a proof
bundle, CI artifact or public backup.

To exercise restoration without replacing the original store:

```sh
unimatrix verify --offline preserved.bundle --expect PACKAGE_ID
unimatrix store init ./restored-store
unimatrix pin --offline preserved.bundle --expect PACKAGE_ID --store ./restored-store
unimatrix pull PACKAGE_ID --store ./restored-store --output restored.bundle
unimatrix verify --offline restored.bundle --expect PACKAGE_ID
```

Repeat for each required package. A successful restore establishes integrity of
those copies, not fresh mathematical verification. Run `verify-lean` with a new
evidence directory when fresh replay is required. Revalidate report signatures and
checkpoint relationships with independently retained keys and anchors; apply the
explicit current provenance policy rather than accepting a saved policy verdict.

An interrupted write can leave an incomplete file. Do not overwrite it in place or
assume a retry repaired it. Preserve failed evidence, use a new store/output path,
and restore from a copy that passes identity validation. Switching which store a
caller uses is an operator action; no automatic failover, garbage collection or
transactional crash repair is implemented. If no valid copy remains, report the
artifact unavailable. Its remembered digest cannot reconstruct its content.

## Triage failed operations

| Observation | Operator response | Claim that must not follow |
|---|---|---|
| Missing object, HTTP 404 or unavailable source | Try an authorised independent copy with the same expected ID | The proof is false |
| Digest, closure or canonical representation mismatch | Preserve the suspect bytes separately; obtain and revalidate another copy | Another source’s success validates these bytes |
| TLS or transport failure | Inspect the selected host and OS trust configuration; retry explicitly | Disable certificate checks or follow an unexpected redirect |
| Existing output or interrupted write | Select a new private destination; inspect retained failure evidence | The old output is complete |
| Missing checker, unsupported host or supervisor | Supply the documented prerequisites on an appropriate host | Integrity success substitutes for mathematics |
| Timeout, resource exhaustion or generic checker nonacceptance | Inspect the scoped replay report and cleanup observations | A theorem has been mathematically refuted |
| Missing cleanup confirmation | Stop accepting that execution; inspect the owned supervisor state | A checker exit alone qualifies the run |
| Incompatible authenticated checkpoints | Preserve both original envelopes and exact observation inputs | Majority signatures resolve the contradiction |
| Suspected signing-key compromise | Stop using the key and update explicit operator trust/revocation policy | Historical signatures are erased or the key proves operator identity |

There is no automated crash/reboot reconciliation for the native supervisor and no
network key-rotation service. Do not delete unrelated services or rewrite historical
attestations during incident handling. A newly generated identity is a new key; it
does not inherit trust or establish an additional independent operator.

## Remote development evidence

Use run APIs to inspect conclusions, exact source/tool bindings, compact receipts
and artifact metadata. Do not download complete archives for routine coordination.
Retained artifact IDs and SHA-256 digests bind the available bytes; they do not
extend retention. Current GitHub qualification artifacts expire after 30 days.
Long-term retention needs an explicit authorised destination and transfer before
expiry. This guide does not provision one or claim an evidence archive was copied.

An operator should record restoration drills and any separately performed replay
as new evidence, including the inputs, tools, results and limitations. The existing
ledger qualification includes a controlled incomplete-write/restore drill: a
truncated addressed entry must remain rejected and unchanged; an exported backup
is restored into a new private store, retrieved and freshly replayed offline.
Only a passing exact-source run establishes those observations. The drill uses one
runner/filesystem and does not simulate power loss, kernel failure, independent
storage or the native supervisor's crash/reboot reconciliation. Written procedures
alone are not evidence of any drill or independent operator reproduction.

## Release inventory verification

Obtain a trusted verifier and selected public key independently of the candidate
being checked. Supply the exact expected source revision and version:

```sh
unimatrix release verify release-envelope.json --source COMMIT --version VERSION --public-key trusted-key --directory assets
node verification/release/verify.mjs release-envelope.json trusted-key COMMIT VERSION assets
```

Both commands verify signatures and every listed asset before reporting success;
neither executes or installs the files. Use a quiescent Linux directory with exactly
the listed regular files. The Node bootstrap accepts only compact canonical JSON
envelope transport, a stricter profile than the general DSSE parser. Acquire its
source independently; downloading both a verifier and trust key from a compromised
server cannot authenticate that server's release.

The candidate workflow compares two native builds in separate target directories
on one runner. This tests that configuration, not independent build reproducibility.
Collected Cargo notices and dpkg/ldd records are inputs to release review; they do
not establish complete external-tool notices, legal compatibility, every runtime
component or long-term retention. The package intentionally excludes multi-gigabyte
Lean installations. TEST-ONLY envelopes and keys are public fixtures with no release
authority. Production publication must use the exact qualified release packet and
its authorised signing identity; deployment authorisation does not turn a test key
into that identity.
