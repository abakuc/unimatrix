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

Exports include upstream Lean/Std definitions. Retain the pinned upstream Apache-2.0
licence (LEAN-LICENSE) and attribution in the research artifacts and any derived
package; do not relabel all exported knowledge as MIT. Unimatrix's implementation
and original fixtures remain MIT. The upstream licence was read at Lean v4.36.0;
its SHA-256 is 8b28515ffffc5c0fe2807d8ae3735b00b324d9b7ce807dd63ff6ac8922fbce7e.
A general knowledge licensing
compatibility engine is not implemented.

The transport fixture packages those exports through the native CLI using explicit
profile 2. Independent Node SHA-256 framing checks every object and the canonical
manifest against the Rust output. Profile 1 must refuse the oversized proof. The
actual bundle is verified with networking disabled. Its CLI mathematical dimension
must stay not_evaluated and requiring mathematical verification must still fail.
The included Allium artifact governs verifier admission, not ledger semantics;
specification mapping is explicitly not evaluated. This is not the complete ledger
reference demonstration. Exported knowledge retains MIT AND Apache-2.0 metadata and
the upstream licence artifact; the Unimatrix software licence remains MIT.

The transport fixture now uses an explicit Unimatrix Lean-export policy. The Rust
CLI prepares a comparator configuration from bound expected inputs, rejecting
unknown fields and unsupported axiom requirements. The research harness separately
replays valid and weakened exports with that generated configuration and network
access disabled. Native preflight never reports mathematical execution; this
external experiment still does not qualify a production sandbox or installed-tool
validation. Original fixture identities change when the policy artifact changes.
