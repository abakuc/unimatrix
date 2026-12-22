# Verify a catalogue proof in your own project

Add the action to an existing job, or create `.github/workflows/unimatrix.yml`.
Use Ubuntu 22.04 x86-64, `contents: read`, checkout with credentials disabled, and
pin this action to an exact reviewed commit. No Abakuc account, private repository
access, publication token or Vinculum installation is needed.

```yaml
name: Unimatrix
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:
concurrency:
  group: ci-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
      - uses: abakuc/unimatrix/actions/verify@REVIEWED_COMMIT_SHA
        with:
          proof: snapshot-convergence
```

Replace `REVIEWED_COMMIT_SHA` with the exact revision selected from the catalogue's
setup instructions. Do not use a floating main branch in production. Run project
tests in your existing CI; optionally pass `test-report: path/to/go-test.jsonl` from
`go test -json`. This is classified as caller-supplied empirical evidence, not an
independently reproduced result. A valid proof does not prove your implementation.

The action verifies the catalogue-pinned package and independently selected request,
authenticates the public Rust release, prepares pinned native tools, and performs
fresh mathematical replay with network-disabled checker execution. Preparation
requires outbound access and sudo on the reviewed runner. It is not a generic
hostile-source execution service and must not run on a secret-bearing self-hosted
runner. It never executes submitted Lean source or project build commands.

Results appear in the calling repository's Actions summary and its
`unimatrix-RUN-ATTEMPT` artifact, retained for 30 days. Original reports, checker
logs, subject binding and `registration.json` stay there. The action grants no
permission to publish a private repository's identifiers or evidence.

To register public reuse, inspect `registration.json` and propose its public
references in `catalogue/index.json` through a reviewed PR. Keep raw evidence in the
project; include artifact IDs/digests/expiry from GitHub's API. The catalogue labels
these as project-reported, not independent operator verification. Others can submit
new reusable proof packages through the same review, preserving licences, assumptions,
statement identity, lineage and reproduction instructions.

For local or non-GitHub CI, use the standalone Rust CLI and the proof package's
reproduction instructions. To fork knowledge, download and verify the original,
then use `unimatrix fork --offline BUNDLE --expect PACKAGE_ID --name NAME --output NEW_BUNDLE`.
This creates a new identity and preserves the parent; it does not prove an extension.

## Enterprise adoption and permissions

An external action is executable third-party software. A full commit pin prevents
moving-tag substitution; it does not certify safe behavior or eliminate dependency
and runner risks. Review this source, its pinned nested actions, signed release
bootstrap and downloaded toolchains under your organisation's supplier policy.
The current convenience action uses sudo and outbound access during setup. Run it
on an ephemeral isolated runner without deployment credentials, signing keys or
access to unrelated internal systems. A read-only GitHub token does not prevent
job code from reading the checked-out source or using the runner's network.

Companies can mirror reviewed action sources internally, prepare approved pinned
toolchains, or invoke the standalone CLI in their own CI. Offline verification
needs the complete bundle and approved local tools; no Abakuc API is required.
An internally managed image is an integration option, not a supplied qualified
enterprise image. There is no automatic source/evidence upload to Abakuc.

The optional [reporting action](../report/README.md) has narrowly scoped write
permissions in a separate trusted workflow. Omit it if repository policy forbids
bot comments or labels; the read-only verification job still provides its summary
and artifacts. Public catalogue registration remains a separate reviewed operation.

The hosted Ubuntu runner downloads and authenticates the verifier, public
bundle and prerequisites first. Both native invocations run as the unprivileged
runner in a fresh network namespace with an empty environment apart from PATH
and LANG. The first names an absent Lean directory. It must return local_io
(exit 4) without execution evidence. The second must reproduce the proof with
the pinned installation, fresh execution and confirmed cleanup. The artifact
retains the public bundle, request, input digests and refusal alongside the
normal execution report. A local I/O error by itself establishes no proof.
Independent operator review and application correctness remain separate.
