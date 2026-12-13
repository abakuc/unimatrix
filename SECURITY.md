# Security status and reporting

The standalone 0.1 release line has the explicit support boundary in
[compatibility.md](docs/compatibility.md). Native proof replay accepts exported proof
data under [the local operator and isolation contract](specs/native-lean-replay.md).
It executes no submitted source or build configuration. There is no deployed managed
public verification service. The registry reference does not execute uploaded proofs;
its administration and experimental services are outside the supported 0.1 API scope.

Use GitHub's [private vulnerability reporting form](https://github.com/abakuc/unimatrix/security/advisories/new)
for sensitive findings. The repository's private-reporting setting was queried through
the authenticated GitHub API and confirmed enabled on 2026-12-13. This is a configuration
observation, not evidence of a submitted report, maintainer response or response-time SLA.
Do not put credentials, proprietary proofs or exploit details in public issues.
Include affected version/source, platform, a minimal non-confidential reproducer and
impact. If the private form is unavailable, use an established private maintainer
channel; do not move sensitive details to a public issue as a fallback.

Review and fixes target the latest published 0.1 patch. No paid support or guaranteed
response time is implied. Retain historical release files for reproducibility; a valid
historical signature does not establish that an old vulnerable implementation is safe.
Follow release advisories and independently select current trust roots and policies.

[The threat model](docs/security/threat-model.md), [readiness inventory](docs/release-readiness.md)
and exact-source run evidence distinguish implemented controls from remaining gaps.
Finite models, tests, fuzzing and same-operator replay do not prove the absence of parser,
kernel, host or sandbox vulnerabilities. Whole-core refinement, independent operators,
enterprise tenant isolation and public hostile-code execution remain separate work.
