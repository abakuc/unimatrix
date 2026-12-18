# Unimatrix

A network for portable, independently verifiable engineering knowledge.

See [Latinum](examples/latinum/README.md) for a worked example of reusing reservation and release proofs.

Looking for reusable proofs? Start with the [knowledge packages](knowledge/README.md)
and [catalogue](catalogue/index.json), including the independently versioned
[snapshot-convergence package](knowledge/snapshot-convergence/README.md).
The repository's `proofs/` qualifies Unimatrix itself; `examples/` contains usage
demonstrations. A published package does not automatically verify its consumers.

Status: **Standalone [release line](https://github.com/abakuc/unimatrix/releases).**
The [0.1 compatibility contract](docs/compatibility.md) defines the supported local
verification scope and the surfaces that remain experimental. The release listing
is authoritative for published versions. This is not a 1.0 API-stability claim.
Includes the Linux CLI, standalone registry, browser cryptographic verifier and signed asset inventory.
Full initial-release and distributed-service criteria remain incomplete.
Rust and MIT are the implementation decisions. Allium owns behaviour; Bend owns
formal model verification. Vinculum remains the engineering harness. Unimatrix
will not require an Abakuc account or service to verify a retained package.

Start with [the first contract](specs/local-verification.md),
[proof scope](proofs/README.md), [threat model](docs/security/threat-model.md)
and [remote qualification](docs/remote-qualification.md).
See [architecture and assurance boundaries](docs/architecture.md) for the implemented
components and proposed runtime services.
See [independent operation and recovery](docs/operations.md) for installation,
preservation, restoration and incident-handling boundaries.
The [consumer integration plan](docs/integration-plan.md) defines proposed producer,
UI and infrastructure boundaries and the pending service backlog.
The [release readiness inventory](docs/release-readiness.md) maps adversarial
requirements to existing controls and remaining gaps; it is not passing evidence.
Internal repository discovery and local exploratory evidence are not part of this
public bootstrap. Qualification is scoped to exact commits and run evidence.

The first release target is an MIT-licensed Rust CLI that verifies a portable Bend
package offline. Hash validation, mathematical validity, specification mapping,
implementation correctness and reproduced evidence are separate claims. None is
established by the presence of a manifest or a successful build alone.

The default CLI operations check bounded portable package integrity. The explicit
`verify-lean` adapter replays exported proof data under a Linux supervisor and
requires independently selected tools and inputs. Separate report-signing commands
authenticate supplied claims without reproducing them.
Requiring mathematics on the integrity-only command without an explicit runtime
still fails with `checker_unavailable`. The standalone registry hosts explicitly
authorised public packages through a bounded loopback HTTP service; it does not
execute uploads. See [native deployment](deployments/native/README.md). Managed
public submission and distributed execution remain separate milestones.

Build with the pinned Rust toolchain: `cargo build --release --locked`. Development
qualification runs on GitHub; ordinary independent consumers can build locally.
Run `unimatrix --help` for commands and read the
[package contract](specs/package-integrity.md) and [format decision](docs/adr/0002-package-profile.md).

```
unimatrix id proof proof.bend
unimatrix pack manifest.json objects proof.bundle
unimatrix verify --offline proof.bundle --expect umx:1:package:sha256:<digest>
```

The manifest declares exact typed IDs for every required artifact. Store artifacts
under `objects/<kind>-<digest>`; the CLI validates their contents and recursively
includes parent/dependency packages. Every manifest field is required. See
[the canonical fixture](conformance/manifest.json) for schema shape; its payloads
are test strings, not a mathematical proof. Output creation refuses existing files.
Verification needs no account, network connection or Vinculum installation. That
statement applies to integrity. Native mathematical replay additionally requires
the supported local toolchain and execution environment described below; the full
initial release criteria remain incomplete.

For proof-term objects larger than 1 MiB, `id --profile 2` and `pack --profile 2`
explicitly select the 4 MiB object profile. The complete bundle stays bounded at
16 MiB. Default commands retain profile 1 limits; object and package identities
remain independent of transport profile. See [ADR 0003](docs/adr/0003-proof-term-bundle-profile.md).

Software, original specifications and documentation in this repository are MIT
licensed. Published knowledge retains its own licensing; see
[knowledge licensing](docs/knowledge-licensing.md).

The deterministic core also [binds explicit checker inputs](specs/check-input-binding.md)
to a checked bundle. This selects immutable artifacts against caller requirements;
it does not execute or approve a mathematical checker.

`unimatrix prepare-check --offline proof.bundle --request request.json` binds
explicit requirements and produces a restricted Lean comparator configuration.
It executes no checker and reports mathematics as not evaluated. See the
[preflight contract](specs/lean-export-preflight.md) for request and policy schemas.

`unimatrix check-toolchain --offline proof.bundle --request request.json --installation DIRECTORY`
checks a Linux x86-64 installation snapshot against an explicitly selected toolchain
descriptor. It executes no tool and grants no mathematical verdict. See the
[installation contract](specs/toolchain-installation.md), including its quiescent-tree
assumption and the distinction between snapshot matching and execution isolation.

Experimental native replay:

```
unimatrix verify-lean --offline proof.bundle --request request.json \
  --installation /path/to/lean-4.36.0-linux --sandbox /path/to/bwrap \
  --sandbox-sha256 <independently-approved-binary-digest> \
  --evidence-directory /path/to/new-private-directory
```

Read the [native replay contract](specs/native-lean-replay.md) before use. The
supported installation tree is pinned; package authors cannot select arbitrary
checker executables. The local operator must supply a trusted, quiescent Linux
host with systemd, cgroup v2, user namespaces and noninteractive supervisor
permissions. No tools or host policy are installed automatically. The command
retains fresh execution evidence and reports separate verification dimensions.
Generic checker nonacceptance is inconclusive, not a claim that a theorem is false.

`sign-report`, `export-public-key` and `verify-report` provide bounded DSSE/Ed25519
report provenance. Signing is a separate key-holder endorsement; it executes no
proof. Verification checks an independently selected public key and all seven
expected input identifiers, leaving mathematics not evaluated. See the
[signature contract](specs/report-signatures.md) for raw key formats, file protection,
commands and their limits. `verify-report` alone does not evaluate freshness,
revocation or operator policies; the explicit policy command below is separate.

Local contributions preserve immutable history:

```
unimatrix fork --offline parent.bundle --expect PACKAGE_ID --name 'Community fork' --output fork.bundle
unimatrix evidence add --offline fork.bundle --expect FORK_ID --subject SUBJECT_ID --file evidence.json --output child.bundle
unimatrix lineage --offline child.bundle --expect CHILD_ID
```

Each child retains its parent and licence attribution; attached evidence is
submitted, not reproduced. Outputs are new private files. No publication, approval
or mathematical verification is implied. See the [contribution contract](specs/local-contributions.md).

A private Linux store can preserve and retrieve complete bundles by package ID:

```
unimatrix store init ./private-store
unimatrix pin --offline proof.bundle --expect PACKAGE_ID --store ./private-store
unimatrix pull PACKAGE_ID --store ./private-store --output retrieved.bundle
unimatrix export PACKAGE_ID --store ./private-store --output portable.bundle
```

Persisted content is revalidated on every retrieval. Existing entries and outputs
are never replaced. This is local retention, not guaranteed long-term availability
or a public registry. See [preservation and recovery limits](specs/local-preservation.md).

`unimatrix node init --directory ./new-identity` creates a private local Ed25519
identity on Linux. Its `signing-seed` and `public-key` files work with the explicit
report signing and verification commands. It starts no service and establishes no
operator independence or acceptance authority. See the [identity contract](specs/local-node-identity.md).

`policy evaluate --request REQUEST --policy POLICY --reports REPORTS --at UNIX_SECONDS`
checks explicit operator-aware signature provenance with key windows and revocations.
Multiple nodes assigned to one operator count once. A satisfied provenance threshold
never establishes mathematical truth or real-world independence. See the
[policy contract](specs/provenance-policy.md).

`transparency inclusion` and `transparency consistency` check bounded SHA-256
history-tree relationships against explicit roots. These commands do not authenticate
checkpoints or establish mathematical truth. See the
[Merkle verification contract](specs/merkle-verification.md).

The `unimatrix-wasm` crate exposes a bounded JSON verification adapter for native
and browser runtimes. It reuses the same deterministic modules and accepts explicit
expected identities, keys, policies, times and Merkle roots. See the
[portable contract](specs/portable-verification.md). The separate remote conformance
workflow tests native, Node WASM and headless Chrome; its retained JS/WASM artifacts
are candidate builds, not signed releases. Full Lean verification remains native.

`checkpoint sign` and `checkpoint verify` authenticate canonical log-root claims
using distinct DSSE payloads and typed checkpoint identities. Signature verification
is also exposed by the portable adapter. A signature establishes neither consistency
nor witnessing. See the [checkpoint contract](specs/signed-checkpoints.md).

`witness checkpoint` signs only after locally reproducing an explicitly anchored
checkpoint relationship. `witness verify` and the portable witness operation repeat
that validation before accepting the witness signature. This is offline pair checking,
not a persistent witness service or global split-view guarantee. See the
[witness contract](specs/checkpoint-witness.md).

The offline `log` commands create bounded immutable history snapshots, append to a
new file using an expected parent root/size, and generate checkpoints and Merkle
paths. Prior files are preserved; no public publication or persistent witness service
is implied. See the [local log contract](specs/local-log.md).

`fetch PACKAGE_ID --url HTTPS_URL --output NEW_BUNDLE` explicitly retrieves a bounded
portable package and validates its identity and complete closure before saving it.
It follows no redirects and does not accept remote verification claims. See the
[retrieval contract](specs/remote-retrieval.md) for transport restrictions and limits.
This client does not implement a registry or publish any knowledge.

`reports inspect --request REQUEST --reports REPORTS` authenticates exactly bound
reports and preserves differing claims per verification dimension. It does not vote
on truth, establish operator trust or reproduce execution. See the
[claim inspection contract](specs/report-conflicts.md).

The local `disclosure inventory` and `disclosure check` commands cover every object
in an exact package review, including ancestor dependencies. Supplied review labels
are not authority or licensing permission. See the
[disclosure coverage contract](specs/disclosure-coverage.md); publication remains disabled.

The portable verifier's disclosure operation independently repeats that bounded
coverage comparison in the browser; it does not authenticate reviewers or grant
publication rights. A checked comparison can still report restrictions or an
incomplete review.

`release sign` and `release verify` authenticate a bounded release inventory and
compare every listed file without executing it. See the [release delivery contract](specs/release-delivery.md).
The remote candidate packager includes native/WASM/source assets, dependency notices
and environment inventories. Its signatures use a public test key; they are not
production releases or new trust roots. An independent Node/OpenSSL verifier is
provided for separately trusted bootstrap use.


The durable-services candidate adds a private operator queue and persisted witness
anchors. See [queue semantics](specs/durable-verification.md) and
[witness recovery](specs/durable-witness.md). They are not part of alpha.2. Queue
recording, signed witness history and mathematical verification remain separate
claims; use the exact-source qualification linked from the candidate PR.


Selected pull preservation is available through `mirror init`, `mirror sync`,
`mirror status` and `mirror export`; see [the mirror contract](specs/selective-mirroring.md).
It preserves full portable dependency closures in private storage and revalidates
cached bytes, without public redistribution or mathematical execution. The optional
[Go transport client](clients/go/README.md) returns explicitly untrusted bytes for
existing-language consumers. Neither interface establishes full federation or a
Vinculum/Holodeck integration. Consult the exact release inventory for shipped assets.

## Propose reusable knowledge through an API

The opt-in [registration API and Go SDK](docs/registration-api.md) support signed
private submissions, status, immutable corrections and exact-proposal reviews.
A shared JSON schema describes the form. This standalone interface is separate
from package publication and the public GitHub issue form; no managed Abakuc API
activation or mathematical verification is implied by registration.

The experimental [ground derivation verifier](specs/derivation.md) replays a
bounded certificate offline, including unresolved claims. The synthetic vector
below illustrates the command. Use a separately authenticated pin and epoch
for real work.

```
unimatrix verify-derivation --offline \
  --expect sha256:44731edb300664b45116ff957237c137e7896edc63c47797d20e662304c4acd3 \
  --now 7 < conformance/derivation.json
```
