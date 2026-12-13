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
