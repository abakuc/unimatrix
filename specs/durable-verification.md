# Durable verification services

Status: next increment contract under development; not implemented by this document.

A durable work item identifies immutable bundle and seven expected checker inputs,
request identity, attempt identity and explicit execution policy. Queue admission is
operator-authorised work, not mathematical success. A public registry publisher key
must not implicitly grant managed compute or unrestricted worker authority.

The first worker adapter must reuse the existing native exported-proof replay. It
accepts no arbitrary command, source build, executable path or host credential from
a knowledge package. Approved toolchain installation and sandbox paths are trusted
operator configuration. Workers have no registry publication key. Mathematical
results retain native replay classifications and observed cleanup; a queue's
completed state only means a result was durably recorded. Missing resources, worker
death and lost acknowledgements remain infrastructure outcomes.

State transitions: queued -> leased -> recorded, or leased -> expired -> queued
while the bounded attempt budget permits. A lease binds one request/attempt/worker,
unpredictable token and exclusive expiry; only its current owner can record a result.
An expired worker cannot overwrite a newer attempt. Retried executions use fresh
private evidence directories. Retained cached reports are labelled reused, never
newly reproduced. Cancellation prevents new leases and does not falsely claim an
already running sandbox has stopped; termination and cleanup observations are separate.

Persist state atomically under explicit concurrency control. After interruption,
reconcile a recorded result before retrying; never delete pending or failed evidence
to produce a clean status. Explicit resource limits cover queue depth, attempts,
lease duration, retained evidence and active workers. External signed attestations
require independently controlled signing authority after result qualification.

Qualification must cover simultaneous claims, expired leases, forged worker tokens,
stale completion, interrupted result writes, missing toolchains, denied host/network
access, resource exhaustion, complete cleanup and preservation of failed attempts.
A test double establishes orchestration behavior only; the final rig must execute
actual pinned native verification and preserve separate evidence for it.

## Initial local queue profile

The first queue is private operator-controlled Linux state, not public managed
compute admission. Its trusted filesystem operator submits jobs and runs workers;
registry publisher grants are not reused. A request uses strict JSON fields expected
(the seven ExpectedCheckInputs IDs), lease_seconds (180..600), max_attempts (1..3),
nonce (32 lowercase hex characters), profile=native_lean_export_v1 and
schema=unimatrix.verification-job.v1. Identity is the existing EvidenceId domain over
fixed canonical bytes. Requests/journals are at most 64 KiB. Nonce distinguishes
intentional repeated work; the same request identity must be idempotent.

The pure core replays at most eight typed Claim/Record/Cancel events, requiring
nondecreasing explicit times, fresh nonzero 32-byte lease tokens, bounded attempts,
exclusive current lease ownership and completion strictly before expiry. Expiry
permits a new claim only if the attempt budget remains. Terminal recording/cancellation
cannot be silently reset. Lease tokens are private capabilities, redacted from Debug
and omitted from status; they are not operator identities or mathematical evidence.
The operational journal is validated on each reload. It never constructs a qualified
proof. A stored result is always a historical claim until separately reproduced.

The filesystem adapter admits at most 128 retained jobs, 16 interrupted submission
staging directories, three attempts per job and four simultaneous workers. Input
bundles remain bounded at 16 MiB and recorded reports at 1 MiB. Failed submission
staging is retained for operator investigation; it is not silently overwritten.
Native execution evidence uses the existing supervisor limits. Deploy on a dedicated
quota-controlled filesystem: the queue does not establish a disk quota for native
toolchain/evidence files. Exhausted storage fails closed and requires operator
retention review; automatic deletion is not authorised by this interface.

A fsynced journal.pending can recover only one valid extension of the committed
journal; a recorded extension also requires the exact retained result digest and
request/attempt binding. Recovery never produces a fresh-execution claim. Preflight
failure after leasing leaves an expired/retryable attempt, not a mathematical failure.
A worker reports completion only after durable result and journal commitment. Failed
or stale completion cannot overwrite a newer owner or cancellation. Local clock and
private directory ancestors are trusted operator inputs, not hostile-host protection.
