# Signed transparency checkpoints

A checkpoint is a log operator's immutable claim about a history-tree root and size.
A valid signature authenticates that claim; it does not prove inclusion, consistency,
availability, publication authorisation or mathematical correctness. No log service,
public append operation, witness quorum or production deployment is introduced here.

The canonical payload has fixed fields in order: log, root, schema, size. Schema is
unimatrix.checkpoint.v1. log is an independently selected opaque `log:<64 lowerhex>`
identifier, separate from signing keys. root is the existing `sha256:<64 lowerhex>`
Merkle hash. size is an exact u64 JSON integer. Empty trees require the canonical
empty root. Maximum payload 4096 bytes. Unknown/duplicate fields, unsupported schema,
malformed identifiers, noncanonical signed payloads and invalid empty roots fail.

Identity uses the existing object domain framing with new kind `checkpoint` and a
strong CheckpointId type. Existing kind identities and bundle encodings are unchanged.
Older implementations explicitly reject the unsupported kind; no downgrade is used.
Signed envelopes are external to the payload and cannot create circular identities.

DSSE payload type is application/vnd.unimatrix.checkpoint.v1+json, using the existing
strict Ed25519 envelope procedure. Signatures for reports cannot qualify checkpoints
or vice versa. Verification requires independently selected log identity and public
key. No key rotation, expiry or revocation policy is inferred by this operation;
caller trust selection remains explicit. Log identity is not proof of real-world
ownership. A future trust policy can authorise replacement keys without changing it.

Private SignatureCheckedCheckpoint values can be produced only by verifying the
actual signature, canonical payload and log binding. Persisted envelopes must be
revalidated. Tree size/root and content identity can be inspected only as authenticated
claims, not append-only history. Later witness transitions must additionally bind the
previous locally selected checkpoint and validate the consistency relationship.

CLI: checkpoint sign PAYLOAD --key PRIVATE_SEED --output NEW_ENVELOPE; checkpoint
verify ENVELOPE --log LOG_ID --public-key PUBLIC_KEY_FILE. Signing normalises validated
JSON to canonical payload; verification requires canonical signed bytes. Existing
private Linux key-file rules and exclusive output rules apply. No key is passed to
proof execution. Invalid input/signatures return 2, missing signing platform 3, I/O 4.

Portable adapter operation checkpoint accepts envelope_base64, log and key and
returns exact size as a decimal string. It exposes verification only. Mathematical,
implementation and empirical dimensions remain not evaluated. Node/OpenSSL independent
signers and native/WASM/browser vectors must qualify binding, canonicalisation,
cross-payload confusion, changed roots and wrong keys.

Allium models signature, canonicality and log binding as explicit adapter facts,
with one guard-removal control per requirement. It does not prove Ed25519, SHA-256,
the parser, real-world log ownership, Rust refinement or append-only storage.
