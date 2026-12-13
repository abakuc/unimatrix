# Persistent local publication history

Candidate contract. This extends the existing UMLG snapshot protocol with a private
Linux operator store. It is not a network publication endpoint. Logging opaque entry
bytes does not authorise disclosure, establish their truth or publish a package.

Initialisation selects one LogId. Current state is a typed CheckpointId referencing
an immutable snapshot whose checkpoint and root are recomputed on every read. Append
requires the caller's expected root and size and serializes with other writers. The
new snapshot must preserve every prior entry in order and add exactly one bounded
entry. Duplicate identical entries return their existing index, explicitly labelled
previously recorded; this profile is an idempotent event set with ordered first
observation. Distinct occurrences require distinct event content.

Persist and fsync the snapshot before creating a pending pointer. Atomic pointer
replacement and parent-directory fsync precede successful return. A complete pending
pointer may recover only a snapshot extending the current one by exactly one entry;
all prefix bytes must match. An incomplete or conflicting file fails closed. A full
orphan snapshot is adopted only by explicitly retrying the same append, and is never
reported as freshly created. No failed state is automatically deleted.

The profile caps entries at 64 KiB, history at 128 entries and retained snapshot files
at 129 including the empty anchor. Require external filesystem quota for allocated
blocks and metadata. Parent directories, host clock (if included by the caller),
filesystem and operator are trusted. A malicious operator may fork or restore old
state; independent retained signed checkpoints and witnesses are required to expose
inconsistent histories. This adapter does not claim power-loss qualification.

Export returns a portable UMLG snapshot into a new private file. Existing CLI commands
produce inclusion/consistency paths and checkpoint payloads from that snapshot.
Signing remains a separate operation with an independently controlled seed. A signed
checkpoint's history can be consumed by the persistent witness adapter. Neither this
store nor snapshot export gives the log process signing or registry authority.

Qualification must cover explicit parent binding, two concurrent writers, duplicate
retries, interrupted pointer recovery, malformed snapshots, changed prefix, quota,
no-clobber outputs and exported inclusion/consistency verification. The existing
local-log finite prefix model remains applicable; a new durable-commit projection
must retain its removed-guard negative controls. Neither model establishes Rust
refinement, cryptographic security, filesystem correctness or operator independence.
