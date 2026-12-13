# Operator queue and persistent witness

Candidate functionality, not included in alpha.2. Consult exact-source qualification
before installation. These are private CLI-managed stores, not remotely accessible
worker or witness APIs. Neither process needs an Abakuc account.

Use a dedicated Linux account and quota-controlled persistent filesystem. The queue
account needs the existing approved native replay supervisor permissions described in
../../specs/native-lean-replay.md. A registry account must not acquire those permissions
or access the queue, witness seed, host credentials or private implementation artifacts.
No shared signing seed belongs in a worker directory.

## Queue

Create a new store with `unimatrix jobs init /private/queue`. Prepare strict JSON:

```json
{
  "expected": {
    "package": "<typed package ID>",
    "proof": "<typed proof ID>",
    "statement": "<typed statement ID>",
    "policy": "<typed policy ID>",
    "configuration": "<typed configuration ID>",
    "dependencies": "<typed dependencies ID>",
    "toolchain": "<typed toolchain ID>"
  },
  "lease_seconds": 600,
  "max_attempts": 3,
  "nonce": "0123456789abcdef0123456789abcdef",
  "profile": "native_lean_export_v1",
  "schema": "unimatrix.verification-job.v1"
}
```

The placeholders must be replaced with the exact seven checker inputs. The nonce
allows an explicit new execution request; retries retain it and the job identity.
Submit with `unimatrix jobs submit /private/queue --bundle proof.bundle --request job.json`.
Admission checks bundle integrity/input binding, not mathematics. Retain the returned
job ID. Invoke one worker with:

```sh
unimatrix jobs work /private/queue JOB_ID \
  --installation /approved/lean-4.36.0-linux \
  --sandbox /approved/bwrap --sandbox-sha256 APPROVED_BINARY_SHA256
```

Worker paths and digest come from the operator, never an uploaded job. A worker exit
zero means its result was recorded, not necessarily that native verification passed.
Inspect native_exit and the content-addressed private result under jobs/evidence-HASH/
reports/evidence-HASH. That result preserves the full scoped native report or a
classified preflight failure. Retrying recorded jobs returns execution=not_performed.
It does not regenerate evidence, re-sign a claim or claim independent reproduction.

`jobs status DIRECTORY JOB_ID` replays the journal and validates the recorded result.
`jobs cancel DIRECTORY JOB_ID` prevents further admission; it does not assert that an
already running supervisor has stopped. The existing bounded native supervisor owns
termination and cleanup. Do not delete leased state to force a retry. After expiry,
a new attempt may claim the job while budget remains. The stale attempt cannot record
a completion over its successor. Explicit clock regression is rejected.

Submission staging and failed evidence are retained. Unexpected or partial journal
files fail closed. A valid one-step pending journal is recovered under the job lock;
a completed result must exist with the exact digest and bindings before recovery.
Back up only after stopping all workers and writers; preserve permissions and the
complete directory. Restoring state does not turn retained reports into fresh checks.
The implementation does not provide a daemon, automatic scheduler, remote admission,
authenticated multi-tenant queue or automatic retention/deletion.

## Witness

Initialise with independently selected registry and witness public keys plus an
already authenticated checkpoint, using `witness state init` as described in
../../specs/durable-witness.md. Keep the witness seed outside the state directory.
Advance only with an authenticated checkpoint and consistency proof. `state status`
revalidates the retained signed chain back to its explicit initial anchor.

A retry returns the original witness signature marked previously recorded. A failure
to create the output file may follow a durable state commit; retry with a new output
path. Authenticated incompatible roots are retained as conflict evidence. Never remove
or replace the anchor to conceal that conflict. A different initial anchor requires
an explicit new store and must not be presented as the continuation of the old one.
There is no network gossip or independently established operator diversity here.
