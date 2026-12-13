# Persistent independently anchored witness

Status: implementation contract under development.

Extend the existing checkpoint/WitnessReady verifier with a private Linux state
adapter. Initialisation explicitly selects the log ID, registry public key, witness
public key and authenticated initial checkpoint. This is a trust anchor selected by
the operator, not proof that the registry has never shown another history.

Each observation revalidates the stored registry checkpoint and chain under those
trust roots, verifies the new checkpoint and consistency proof, and signs only the
exact WitnessReady relationship. Serialize observations with an interprocess lock.
The private witness seed remains separate from the state and registry processes.
Reject the wrong signing key, changed log, malformed proof, stale parent, rollback,
incompatible same-size roots and exceeding retained-state limits.

Persist the signed witness, original checkpoints and consistency material together
before atomically changing the current anchor. Do not return a fresh successful
observation until that commit is durable. A retry of the same committed observation
returns the original receipt labelled previously recorded; it is not a new witness
or independent observation. An unreferenced staging record after a crash never
changes the anchor. Preserve conflicting authenticated checkpoints separately and
never advance through the discrepancy. No majority resolves an incompatible root.

The state directory and quiescent ancestors are host-operator controlled. The adapter
does not withstand a compromised witness host or prove real power-loss behavior.
Witness independence, gossip, real split-view detection across disconnected operators
and externally obtained trust roots remain separate requirements. No mathematical
endorsement follows from witnessing a publication history.

Commands:
- `witness state init DIRECTORY --log LOG_ID --registry-key PUBLIC_KEY_FILE --witness-key PUBLIC_KEY_FILE --checkpoint INITIAL_ENVELOPE`
- `witness state status DIRECTORY`
- `witness state advance DIRECTORY --checkpoint NEXT_ENVELOPE --proof PATH_JSON --key SEED_FILE --output NEW_ENVELOPE`

The initial profile retains at most 128 records and 128 conflict records, each at
most 64 KiB, with checkpoint envelopes capped at 16 KiB and consistency paths at
65 hashes. Full stored-chain validation is bounded by those limits. Stored public
keys are canonical base64; identity and mathematical signature validation remain
in the existing attestation implementation. The current pointer is a typed optional
AttestationId, never a boolean qualified state. Every prior link is independently
revalidated back to the explicit initial anchor on each status/advance operation.

The state lock covers chain validation, signing, durable record, pointer update and
output creation. If output creation fails after commit, retry with a new output
path; the original signature is returned as previously recorded. Repeating the
initial anchor creates no witness signature or output file. A complete unreferenced
record may be adopted only during an explicit retry of that same observation after
full chain, parent, key and checkpoint revalidation; it is labelled recovered,
not freshly signed. An incomplete record or conflicting pending pointer fails
closed for operator inspection. No automatic deletion repairs these failures.
