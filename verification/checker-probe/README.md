# Checker research contract

This harness evaluates a pinned upstream tool on original, reviewed arithmetic
fixtures. It is not a package adapter, release gate, public submission service,
formal Rust implementation proof or demonstration of independent operators.
The existing Allium admission model and protected evaluator are unchanged.

Inputs are the source revision, Lean 4.36.0 archive with its pinned SHA-256,
Ubuntu 22.04 runner, Bubblewrap and explicit axiom list. Record exact commands,
tool version, fixture sources, output and source revision in the run's artifacts.
Network access during setup is allowed. The upstream comparator's build/export
isolation remains enabled. Only dependency-free TOML configuration is resolved
outside it; proof source is never compiled by an unsandboxed preparatory command.

Expected observations:

- Original integer transfer arithmetic is accepted by the official kernel.
- An incomplete solution is rejected specifically for sorryAx.
- A weaker True statement is rejected specifically for theorem mismatch.
- An added assumption is rejected specifically as an unapproved axiom.

Timeout, tool absence, namespace failure, unknown output and unrelated build failure
do not satisfy any negative control. The harness must fail if the valid fixture is
not accepted or any expected rejection reason is absent. The registered challenge's
proof hole is distinct from the completed solution's permitted axiom closure.

The process timeout is a research-run bound, not a complete resource policy for
hostile workloads. External kernel diversity, malicious serialized proof terms,
network/secret/CPU/memory/disk/process adversarial controls, exact package binding
and offline native CLI execution remain separate qualification requirements.
No mathematical or implementation pass is added to the integrity CLI by this work.

Full outputs remain in GitHub run artifacts. Compact observations and bounded
diagnostics are queryable from job logs without downloading artifact archives.

## Offline export experiment

The next experiment exports the already checked, reviewed first-party Challenge and
Solution modules to proof-term data using the same pinned toolchain. It records
export sizes and SHA-256 digests. This producer step is restricted to the fixtures
in this repository; it is not an adapter for executing arbitrary submitted source.

Copy only exports and fixed dependency-free configuration into a fresh directory:
no Lean source or compiled module caches. Invoke comparator with both from-export
options in a network-disabled process namespace. The valid export must be accepted;
an export of the weakened statement must fail for the expected mismatch. No build,
export or dependency-resolution stage may run during this replay. Record whether
the exported objects fit the current one-MiB object bound; exceeding it is a profile
limitation, not mathematical invalidity. Preserve any incompatibility as failed
research evidence. This does not yet implement native CLI mathematical verification
or qualify arbitrary hostile proof-term parsing.
