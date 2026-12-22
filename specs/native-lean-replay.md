# Native offline exported-proof replay

Implementation contract for a Linux x86-64 local adapter, not a hosted execution
service. Extends the actual derivation of the five prerequisites in the existing
Allium mathematical-admission model. That finite proof assumes these facts and
does not prove Rust, cryptography, Linux isolation or Lean correctness.

`verify-lean --offline BUNDLE --request REQUEST --installation DIRECTORY
--sandbox BWRAP --sandbox-sha256 DIGEST --evidence-directory NEW_DIRECTORY`
requires independently selected exact inputs, a supported installation descriptor,
an operator-approved Bubblewrap binary digest and a new private evidence directory.
The operator must control the host, installation, binary and directory ancestors
and keep them quiescent throughout the operation. No Abakuc account, network,
Vinculum process or GitHub service is used. Local systemd/cgroup-v2, noninteractive
sudo authority for temporary supervisor units and user namespaces are prerequisites.
Refuse root execution. Do not install tools or alter host policy to make it work.

Revalidate the bundle, all expected identities, Lean policy, supported toolchain
descriptor and complete installation tree. A previous snapshot report is not an
execution credential. Hash the supplied Bubblewrap executable before using it.
This adapter accepts only the independently reproduced upstream tree digest
`4e4581f328acbe658d220627e90356a63656a25b356fc218aeb2acfce67e9e61`, established
from the checksum-pinned archive by PR #9. A package cannot nominate arbitrary
checker bytes merely by providing a well-formed descriptor or expected request.
Materialize only selected proof/statement exports and generated comparator config;
never execute package source, configuration or dependency artifacts as commands.
Create every retained file without clobbering and use a private directory. Treat
configuration/dependency objects as bound opaque provenance, not imported code.

Use a uniquely owned systemd slice and non-root transient service with the existing
minimal Bubblewrap mount/environment profile. No ambient environment credentials,
host home directories, cgroup filesystem or network are exposed. The host OS tools,
system libraries, supervisor, kernel, controller and approved checker remain trusted.
Effective limits must match before execution: memory 1 GiB, swap 0, tasks 64, CPU
100% of one CPU, runtime 60 seconds, stop grace 1 second, control-group termination,
SIGKILL enabled, OOMPolicy=kill, no delegation and NoNewPrivileges=yes. Retain the
existing process limits and 64 MiB temporary filesystem. Stdout/stderr go to private
regular files, bounded by the 8 MiB process file limit; never unrestricted journal
payloads. The controller uses bounded control commands and polling.

The supervisor owns the deadline. Require observed terminal state, exact supervisor
properties, and no remaining tasks before administrative cleanup. Then remove only
the owned service/slice and runtime unit file; require cgroup disappearance. Any
missing observation or cleanup failure prevents a successful mathematical result.
Unexpected controller death remains an explicit limitation: systemd terminates the
workload at its deadline, but reconciliation of retained unit metadata/evidence
after crashes or reboot is not yet qualified.

Only an actual, fresh comparator exit 0 with its exact acceptance output, successful
binding and confirmed cleanup admits mathematics. Return a private completed replay
type internally; no deserializer or caller flag constructs it. Never cache/replay a
previous result as new execution. Record all seven expected IDs, installation and
sandbox digests, profile identity, supervisor properties, limits, output digests,
cleanup and source/tool versions. No signature or organisational acceptance is
implicit. Specification mapping, implementation and empirical dimensions remain
not evaluated even when mathematics passes.

Timeout and OOM/resource signals have their own outcomes. Other nonzero checker
results are `checker_nonacceptance` with mathematics inconclusive: the pinned
comparator conflates some checker and infrastructure failures, so generic exit 1
must not mean invalid theorem. Policy acceptance still fails. Setup, unsupported
platform/tool, toolchain mismatch, malformed package and missing prerequisites are
explicit errors. Success exits 0; unsuccessful completed replay exits 5; invalid
input exits 2; unavailable prerequisites exit 3; local I/O exits 4. Retain failed
reports and output for inspection. A result report is supplied evidence to any
subsequent reader, who must independently validate or reproduce it.

Qualification must run the CLI itself in a network-disabled environment using a
real packaged proof and separately selected request. Include valid, weakened,
incomplete, unapproved axiom and malformed export packages; mismatched toolchain
and sandbox digest; missing supervisor; retry with existing evidence directory;
and observed cleanup for accepted and rejected checks. Existing namespace/resource
controls remain separate rig evidence. Unavailable infrastructure, unsupported
platforms and unqualified crash reconciliation must remain visible limitations.

## Failure diagnostics

For completed checker nonacceptance only, attach a rejection_reason to the
retained report and CLI output. This field is diagnostic. It never grants
acceptance, changes the mathematical result, or authenticates received bytes.

Require supervisor exit-code and status 1. Match complete pinned comparator
diagnostics for statement_mismatch and axiom_policy_rejection. Permit a
single-line Invalid JSON diagnostic for malformed_export. A default kernel
exit with matching rejection message is kernel_nonacceptance, never proof
invalidity. Lean v4.36.0 Lake/CLI/Check.lean runExternalKernel maps any
nonzero child exit to that message. Require a distinct authenticated checker
judgement before claiming established proof invalidity. Missing, mixed,
multiline, unrecognised or contradictory observations remain unclassified.
Timeout, memory and supervisor classifications continue to take precedence.

Compare actual weakened, incomplete and extra-axiom packets with these reasons.
Test unknown exit, misleading fragments, invalid encoding and conflicting output.
