# Explicit offline checkpoint witnessing (next increment)

A witness validates two authenticated checkpoints for one selected log, anchored to
an independently selected previous CheckpointId. It verifies the bounded consistency
path before producing a private WitnessReady state. Different log IDs, an unexpected
previous checkpoint, descending size, incompatible equal-size roots, invalid paths
or signatures fail. Equal checkpoints are an idempotent relationship, not fresh work.
Empty-prefix consistency retains its limited/vacuous scope.

Canonical witness payload references previous and next checkpoint IDs, selected log
and content-addressed consistency evidence, with its own DSSE payload type. Signing
accepts only WitnessReady, never an unchecked payload. Verification of a witness
signature compares exact canonical bytes with a locally reproduced WitnessReady.
A remote claim alone is never called reproduced verification. All required checkpoint
and proof material must be available; missing material is not successful witnessing.

Keys remain separate: log signer, witness signer, operator assignment. The offline
CLI takes explicit keys and previous ID; it starts no service and does not discover
or trust a prior checkpoint from the same potentially equivocal source. No automatic
key rotation/revocation authority is inferred. Multiple keys operated by one entity
remain one operator under provenance policies.

No persistent observation store, gossip, publication server or quorum is claimed.
Witnessing is scoped to the supplied pair. Split views outside observed pairs can
remain undetected. A same-size different-root pair is an authenticated discrepancy,
not proof of every malicious intent. Original signed envelopes remain available.

Allium admission model requires log/checkpoint binding, authenticated inputs and
successful consistency verification (adapter assumptions), with all removed-guard
negative controls. Pure Rust typestate plus Node/OpenSSL and native/WASM/browser
conformance must distinguish model proof, implementation checks and witness operator
independence. No mathematical validity or customer-data disclosure is implied.

The request is at most 512 KiB of strict JSON with required fields
previous_envelope_base64, next_envelope_base64, expected_previous, log, key, path.
Expected previous is a typed CheckpointId; log/key are independently selected trust
inputs, not hints obtained from the envelopes. Key uses the policy's Ed25519 spelling.
Both checkpoint signatures must validate under that selected key/log; implicit key
rotation is not supported. Paths use the established bounded Merkle representation.
Unknown/duplicate fields fail. Envelopes retain exact signed bytes.

Consistency evidence is canonical compact JSON with first, path, schema, second;
first/second are checkpoint IDs and schema is unimatrix.consistency-evidence.v1.
Its typed EvidenceId uses the established framing. Canonical witness payload fields
are checkpoint, consistency, log, previous, schema (unimatrix.witness.v1). Its new
AttestationId uses the additive attestation kind. DSSE payload type is
application/vnd.unimatrix.witness.v1+json. Existing object identities are unchanged.

```
unimatrix witness checkpoint --request REQUEST --key SEED_FILE --output NEW_ENVELOPE
unimatrix witness verify ENVELOPE --request REQUEST --public-key WITNESS_KEY_FILE
```

Signing/verification both reproduce the supplied relationship. Output includes its
limited scope and canonical evidence for retention. No automatic publication occurs.
The portable witness operation takes exact request JSON text, envelope_base64 and
key and revalidates everything before comparing the witness claim. No signing is
exposed to WASM. Invalid inputs return 2, unsupported signing host 3, local I/O 4.
