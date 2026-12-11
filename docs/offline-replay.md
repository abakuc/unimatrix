# Independent native replay

Status: experimental implementation, not a supported release or hosted service.
This guide describes the local interface qualified by the checker research workflow;
each candidate and merged commit has its own run evidence. No account, LLM, Vinculum
installation, registry connection or Abakuc API participates in replay.

Before going offline, obtain the Rust CLI and its dependencies, the independently
selected complete proof bundle and request, the supported Lean installation and an
operator-approved Bubblewrap binary. Building the CLI uses Cargo and the committed
lock; the research workflow retains an unsigned candidate binary with its digest.
That artifact is not a signed release. GitHub is a development/evidence host, not a
runtime dependency. Preserve the required tools separately from the bounded bundle.

The initial adapter supports Linux x86-64 with systemd/cgroup v2 and user namespaces.
Qualification uses Ubuntu 22.04, systemd 249 and Linux 6.8. The operator must have
noninteractive local supervisor authority for temporary units; the command refuses
root execution and does not install privileges or modify sudoers. It invokes fixed
OS tools through sudo, with a non-root checker service. Do not expose this CLI as a
multi-tenant or unauthenticated execution service. Production service hardening and
crash/reboot reconciliation are separate work.

Lean release: [v4.36.0 Linux archive](https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst).
Archive SHA-256: `2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb`.
Installation tree SHA-256: `4e4581f328acbe658d220627e90356a63656a25b356fc218aeb2acfce67e9e61`
under [the tree format](../specs/toolchain-installation.md). Extract with the
release's file permissions and preserve its licensing. Both digests were reproduced
in the PR #9 research runs. Other trees are not accepted for native execution merely
because they appear in a package descriptor. The host OS and libraries remain trusted.

Keep the installation, sandbox executable and evidence directory ancestors under
operator control and quiescent during verification. Select the request independently:
accepting every identifier supplied by an unknown contributor does not establish
that the statement or policy is the requirement you intended to verify.

```
unimatrix check-toolchain --offline proof.bundle --request request.json \
  --installation /path/to/lean-4.36.0-linux
unimatrix verify-lean --offline proof.bundle --request request.json \
  --installation /path/to/lean-4.36.0-linux --sandbox /path/to/bwrap \
  --sandbox-sha256 <approved-binary-sha256> \
  --evidence-directory /path/to/new-private-evidence
```

An accepted run exits 0 and reports mathematics passed under the selected theorem,
axiom policy and official Lean checker. Specification mapping, implementation and
empirical evidence remain not evaluated. The ledger arithmetic fixture is not a
proof of a production ledger. Any unsuccessful completed replay exits 5; generic
checker nonacceptance is inconclusive because this checker version also uses a
nonzero exit for some infrastructure failures. Invalid inputs exit 2, unavailable
supervision exits 3, and local filesystem failures exit 4.

The new evidence directory retains the generated inputs, checker stdout/stderr,
controller command identities and result or failure record. Existing destinations
are refused. These files may contain private proof details: storing them locally
does not authorise publishing them. A successful result requires observed quiescence
before cleanup and cgroup removal. A later consumer must treat the JSON as supplied
evidence until it is validated or reproduced; it is neither a signature nor proof
that an independent operator performed the run.
