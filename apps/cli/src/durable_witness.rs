use crate::{Failure, invalid, io_error, private_state as fs, read, signatures};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};
use unimatrix_attestation::{
    self as attestation,
    checkpoint::{self, SignatureCheckedCheckpoint},
    policy::PublicKey,
    witness::{self, WitnessReady},
};
use unimatrix_core::{AttestationId, EvidenceId, checkpoint::LogId, merkle::MerkleHash};
const MAX_CHECKPOINT: usize = 16384;
const MAX_RECORD: usize = 65536;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    initial: String,
    log: String,
    registry_key: String,
    schema: String,
    witness_key: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    checkpoint: String,
    path: Vec<String>,
    previous: Option<AttestationId>,
    schema: String,
    signature: String,
}
struct Current {
    checkpoint: SignatureCheckedCheckpoint,
    envelope: Vec<u8>,
    signature: Option<Vec<u8>>,
}
fn json<T: Serialize>(v: &T) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(v).map_err(|_| invalid("invalid_witness_state"))
}
fn key(text: &str) -> Result<[u8; 32], Failure> {
    let bytes = decode(text, 32)?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid("invalid_public_key"))?;
    PublicKey::from_bytes(bytes)?;
    Ok(bytes)
}
fn key_file(path: &str) -> Result<[u8; 32], Failure> {
    let b = read(Path::new(path), 32)?;
    let b: [u8; 32] = b.try_into().map_err(|_| invalid("invalid_public_key"))?;
    PublicKey::from_bytes(b)?;
    Ok(b)
}
fn decode(text: &str, limit: usize) -> Result<Vec<u8>, Failure> {
    if text.len() > limit.div_ceil(3) * 4 {
        return Err(invalid("witness_state_limit"));
    }
    let b = STANDARD
        .decode(text)
        .map_err(|_| invalid("invalid_base64"))?;
    if b.len() > limit || STANDARD.encode(&b) != text {
        return Err(invalid("invalid_base64"));
    }
    Ok(b)
}
fn config(root: &Path) -> Result<Config, Failure> {
    fs::directory(root)?;
    fs::directory(&root.join("records"))?;
    fs::directory(&root.join("conflicts"))?;
    let c: Config = serde_json::from_slice(&fs::read(&root.join("config.json"), MAX_RECORD)?)
        .map_err(|_| invalid("invalid_witness_state"))?;
    if c.schema != "unimatrix.witness-state.v1" {
        return Err(invalid("unsupported_witness_state"));
    }
    key(&c.registry_key)?;
    key(&c.witness_key)?;
    Ok(c)
}
fn head(root: &Path) -> Result<Option<AttestationId>, Failure> {
    serde_json::from_slice(&fs::read(&root.join("current.json"), 256)?)
        .map_err(|_| invalid("invalid_witness_head"))
}
fn record(root: &Path, id: AttestationId) -> Result<Record, Failure> {
    let r: Record = serde_json::from_slice(&fs::read(
        &root.join("records").join(id.object_id().filename()),
        MAX_RECORD,
    )?)
    .map_err(|_| invalid("invalid_witness_record"))?;
    if r.schema != "unimatrix.witness-record.v1" || r.path.len() > 65 {
        return Err(invalid("invalid_witness_record"));
    }
    Ok(r)
}
fn path(values: &[String]) -> Result<Vec<MerkleHash>, Failure> {
    if values.len() > 65 {
        return Err(invalid("merkle_path_limit"));
    }
    values
        .iter()
        .map(|s| s.parse().map_err(Failure::from))
        .collect()
}
fn load(root: &Path, c: &Config, mut id: Option<AttestationId>) -> Result<Current, Failure> {
    let log: LogId = c.log.parse()?;
    let registry = key(&c.registry_key)?;
    let signer = key(&c.witness_key)?;
    let initial = decode(&c.initial, MAX_CHECKPOINT)?;
    let mut current = Current {
        checkpoint: checkpoint::verify(&initial, &log, &registry)?,
        envelope: initial,
        signature: None,
    };
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    while let Some(value) = id {
        if !seen.insert(value) || seen.len() > 128 {
            return Err(invalid("invalid_witness_chain"));
        }
        let r = record(root, value)?;
        id = r.previous;
        records.push((value, r));
    }
    for (id, r) in records.into_iter().rev() {
        let envelope = decode(&r.checkpoint, MAX_CHECKPOINT)?;
        let next = checkpoint::verify(&envelope, &log, &registry)?;
        let ready = WitnessReady::prepare(
            &current.checkpoint,
            &next,
            current.checkpoint.checkpoint().id(),
            &path(&r.path)?,
        )?;
        if ready.id() != id {
            return Err(invalid("witness_record_binding"));
        }
        let signature = decode(&r.signature, MAX_CHECKPOINT)?;
        witness::verify(&signature, &ready, &signer)?;
        current = Current {
            checkpoint: next,
            envelope,
            signature: Some(signature),
        };
    }
    Ok(current)
}
pub fn init(
    directory: &str,
    log: &str,
    registry_key: &str,
    witness_key: &str,
    initial: &str,
) -> Result<String, Failure> {
    let log: LogId = log.parse()?;
    let registry = key_file(registry_key)?;
    let witness = key_file(witness_key)?;
    let bytes = read(Path::new(initial), MAX_CHECKPOINT)?;
    let checked = checkpoint::verify(&bytes, &log, &registry)?;
    let c = Config {
        initial: STANDARD.encode(bytes),
        log: log.to_string(),
        registry_key: STANDARD.encode(registry),
        schema: "unimatrix.witness-state.v1".into(),
        witness_key: STANDARD.encode(witness),
    };
    let root = Path::new(directory);
    fs::create_dir(root)?;
    fs::create_dir(&root.join("records"))?;
    fs::create_dir(&root.join("conflicts"))?;
    fs::write_new(&root.join("lock"), b"")?;
    fs::write_new(&root.join("config.json"), &json(&c)?)?;
    fs::write_new(&root.join("current.json"), b"null")?;
    fs::sync(root)?;
    Ok(serde_json::json!({"operation":"witness_anchor_selected","checkpoint":checked.checkpoint().id(),"consistency":"not_evaluated","operator_independence":"not_established","mathematical":"not_evaluated"}).to_string())
}
pub fn status(directory: &str) -> Result<String, Failure> {
    let root = Path::new(directory);
    fs::directory(root)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let c = config(root)?;
    let id = head(root)?;
    let current = load(root, &c, id)?;
    Ok(serde_json::json!({"operation":"witness_state_revalidated","checkpoint":current.checkpoint.checkpoint().id(),"attestation":id,"records":fs::count(&root.join("records"),128)?,"conflicts":fs::count(&root.join("conflicts"),128)?,"mathematical":"not_evaluated"}).to_string())
}
pub fn advance(
    directory: &str,
    next_path: &str,
    proof_path: &str,
    seed_path: &str,
    output: &str,
) -> Result<String, Failure> {
    let root = Path::new(directory);
    fs::directory(root)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let c = config(root)?;
    let previous = head(root)?;
    let current = load(root, &c, previous)?;
    let bytes = read(Path::new(next_path), MAX_CHECKPOINT)?;
    let next = checkpoint::verify(&bytes, &c.log.parse()?, &key(&c.registry_key)?)?;
    let proof: Vec<String> = serde_json::from_slice(&read(Path::new(proof_path), 8192)?)
        .map_err(|_| invalid("invalid_merkle_path"))?;
    let hashes = path(&proof)?;
    let seed = signatures::secret(seed_path)?;
    if attestation::public_key(&seed) != key(&c.witness_key)? {
        return Err(invalid("wrong_witness_signing_key"));
    }
    if next.checkpoint().id() == current.checkpoint.checkpoint().id() {
        if let Some(signature) = current.signature {
            signatures::create(output, &signature)?;
        }
        return Ok(serde_json::json!({"operation":"previously_recorded_or_initial_anchor","checkpoint":next.checkpoint().id(),"attestation":previous,"fresh_observation":false,"mathematical":"not_evaluated"}).to_string());
    }
    let ready = match WitnessReady::prepare(
        &current.checkpoint,
        &next,
        current.checkpoint.checkpoint().id(),
        &hashes,
    ) {
        Ok(r) => r,
        Err(e) => {
            if e.code() == "incompatible_authenticated_checkpoints" {
                if fs::count(&root.join("conflicts"), 128)? == 128 {
                    return Err(invalid("witness_conflict_limit"));
                }
                let evidence = json(
                    &serde_json::json!({"previous":STANDARD.encode(&current.envelope),"next":STANDARD.encode(&bytes),"schema":"unimatrix.authenticated-checkpoint-conflict.v1"}),
                )?;
                let id = EvidenceId::of(&evidence)?;
                let dest = root.join("conflicts").join(id.object_id().filename());
                if !dest.try_exists().map_err(io_error)? {
                    fs::write_new(&dest, &evidence)?;
                    fs::sync(&root.join("conflicts"))?;
                }
            }
            return Err(e.into());
        }
    };
    let id = ready.id();
    let destination = root.join("records").join(id.object_id().filename());
    let (signature, operation) = if destination.try_exists().map_err(io_error)? {
        let r = record(root, id)?;
        if r.previous != previous {
            return Err(invalid("witness_pending_parent_mismatch"));
        }
        let restored = load(root, &c, Some(id))?;
        if restored.checkpoint.checkpoint().id() != next.checkpoint().id() {
            return Err(invalid("witness_pending_binding"));
        }
        (
            restored
                .signature
                .ok_or(invalid("missing_witness_signature"))?,
            "recovered_previously_signed_observation",
        )
    } else {
        if fs::count(&root.join("records"), 128)? == 128 {
            return Err(invalid("witness_record_limit"));
        }
        let signature = witness::sign(&ready, &seed)?;
        let record = Record {
            checkpoint: STANDARD.encode(&bytes),
            path: proof,
            previous,
            schema: "unimatrix.witness-record.v1".into(),
            signature: STANDARD.encode(&signature),
        };
        let encoded = json(&record)?;
        if encoded.len() > MAX_RECORD {
            return Err(invalid("witness_state_limit"));
        }
        fs::write_new(&destination, &encoded)?;
        fs::sync(&root.join("records"))?;
        (signature, "new_observation_recorded")
    };
    let pending = root.join("current.pending");
    if pending.try_exists().map_err(io_error)? {
        let old: Option<AttestationId> = serde_json::from_slice(&fs::read(&pending, 256)?)
            .map_err(|_| invalid("invalid_pending_witness_head"))?;
        if old != Some(id) {
            return Err(invalid("pending_witness_head_conflict"));
        }
    } else {
        fs::write_new(&pending, &json(&Some(id))?)?;
    }
    std::fs::rename(pending, root.join("current.json")).map_err(io_error)?;
    fs::sync(root)?;
    signatures::create(output, &signature)?;
    Ok(serde_json::json!({"operation":operation,"checkpoint":next.checkpoint().id(),"attestation":id,"fresh_observation":operation=="new_observation_recorded","mathematical":"not_evaluated"}).to_string())
}
