//! Locally reproduced, explicitly anchored checkpoint relationships.
use crate::{Error, checkpoint::SignatureCheckedCheckpoint, sign_payload, verify_payload};
use unimatrix_core::{
    AttestationId, CheckpointId, EvidenceId,
    merkle::{ConsistencyScope, MerkleHash, verify_consistency},
};
const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.witness.v1+json";
#[derive(Debug)]
pub struct WitnessReady {
    payload: Vec<u8>,
    id: AttestationId,
    evidence: Vec<u8>,
    scope: ConsistencyScope,
}
impl WitnessReady {
    pub fn prepare(
        previous: &SignatureCheckedCheckpoint,
        next: &SignatureCheckedCheckpoint,
        expected_previous: CheckpointId,
        path: &[MerkleHash],
    ) -> Result<Self, Error> {
        let a = previous.checkpoint();
        let b = next.checkpoint();
        if a.id() != expected_previous {
            return Err(Error("witness_previous_mismatch"));
        }
        if a.log() != b.log() {
            return Err(Error("witness_log_mismatch"));
        }
        if a.size() == b.size() && a.root() != b.root() {
            return Err(Error("incompatible_authenticated_checkpoints"));
        }
        let relationship = verify_consistency(a.size(), b.size(), a.root(), b.root(), path)
            .map_err(|e| Error(e.code()))?;
        let evidence=serde_json::to_vec(&serde_json::json!({"first":a.id(),"path":path.iter().map(ToString::to_string).collect::<Vec<_>>(),"schema":"unimatrix.consistency-evidence.v1","second":b.id()})).map_err(|_|Error("invalid_witness_evidence"))?;
        let evidence_id = EvidenceId::of(&evidence).map_err(|e| Error(e.code()))?;
        let payload=serde_json::to_vec(&serde_json::json!({"checkpoint":b.id(),"consistency":evidence_id,"log":a.log().to_string(),"previous":a.id(),"schema":"unimatrix.witness.v1"})).map_err(|_|Error("invalid_witness"))?;
        let id = AttestationId::of(&payload).map_err(|e| Error(e.code()))?;
        Ok(Self {
            payload,
            id,
            evidence,
            scope: relationship.scope(),
        })
    }
    pub fn id(&self) -> AttestationId {
        self.id
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    pub fn evidence(&self) -> &[u8] {
        &self.evidence
    }
    pub fn scope(&self) -> ConsistencyScope {
        self.scope
    }
}
pub fn sign(ready: &WitnessReady, seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign_payload(ready.payload(), PAYLOAD_TYPE, seed)
}
#[derive(Debug)]
pub struct WitnessSignatureChecked {
    id: AttestationId,
    key: [u8; 32],
}
impl WitnessSignatureChecked {
    pub fn id(&self) -> AttestationId {
        self.id
    }
    pub fn public_key(&self) -> &[u8; 32] {
        &self.key
    }
}
/// Compare a signed witness claim with an independently reproduced exact relationship.
pub fn verify(
    bytes: &[u8],
    expected: &WitnessReady,
    key: &[u8; 32],
) -> Result<WitnessSignatureChecked, Error> {
    let payload = verify_payload(bytes, PAYLOAD_TYPE, key)?;
    if payload != expected.payload() {
        return Err(Error("witness_binding_mismatch"));
    }
    Ok(WitnessSignatureChecked {
        id: expected.id(),
        key: *key,
    })
}

pub const MAX_WITNESS_REQUEST: usize = 512 * 1024;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    previous_envelope_base64: String,
    next_envelope_base64: String,
    expected_previous: CheckpointId,
    log: String,
    key: String,
    path: Vec<String>,
}
impl WitnessReady {
    /// Request trust roots and previous checkpoint must be chosen independently.
    pub fn from_request(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_WITNESS_REQUEST {
            return Err(Error("witness_request_limit"));
        }
        let r: Request =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_witness_request"))?;
        if r.path.len() > 65 {
            return Err(Error("merkle_path_limit"));
        }
        let log = r
            .log
            .parse()
            .map_err(|e: unimatrix_core::Error| Error(e.code()))?;
        let key = crate::policy::PublicKey::parse(&r.key)?;
        let previous = crate::checkpoint::verify(
            &crate::decode_envelope_transport(&r.previous_envelope_base64)?,
            &log,
            key.bytes(),
        )?;
        let next = crate::checkpoint::verify(
            &crate::decode_envelope_transport(&r.next_envelope_base64)?,
            &log,
            key.bytes(),
        )?;
        let path = r
            .path
            .iter()
            .map(|s| s.parse::<MerkleHash>().map_err(|e| Error(e.code())))
            .collect::<Result<Vec<_>, _>>()?;
        Self::prepare(&previous, &next, r.expected_previous, &path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checkpoint, public_key};
    use sha2::{Digest, Sha256};
    use unimatrix_core::checkpoint::Checkpoint;
    fn branch(a: MerkleHash, b: MerkleHash) -> MerkleHash {
        let mut h = Sha256::new();
        h.update([1]);
        h.update(a.bytes());
        h.update(b.bytes());
        format!("sha256:{:x}", h.finalize()).parse().unwrap()
    }
    fn checked(size: u64, root: MerkleHash, log: u8) -> SignatureCheckedCheckpoint {
        let c=Checkpoint::from_json(&serde_json::to_vec(&serde_json::json!({"log":format!("log:{log:064x}"),"root":root.to_string(),"schema":"unimatrix.checkpoint.v1","size":size})).unwrap()).unwrap();
        checkpoint::verify(
            &checkpoint::sign(&c, &[1; 32]).unwrap(),
            c.log(),
            &public_key(&[1; 32]),
        )
        .unwrap()
    }
    #[test]
    fn only_anchored_consistent_authenticated_pairs_can_be_signed() {
        let a = MerkleHash::leaf(b"a").unwrap();
        let b = MerkleHash::leaf(b"b").unwrap();
        let first = checked(1, a, 1);
        let second = checked(2, branch(a, b), 1);
        let expected = first.checkpoint().id();
        let ready = WitnessReady::prepare(&first, &second, expected, &[b]).unwrap();
        assert_eq!(ready.scope(), ConsistencyScope::Extension);
        let signed = sign(&ready, &[2; 32]).unwrap();
        let witness = verify(&signed, &ready, &public_key(&[2; 32])).unwrap();
        assert_eq!(witness.id(), ready.id());
        assert_eq!(
            verify(&signed, &ready, &public_key(&[3; 32]))
                .unwrap_err()
                .code(),
            "invalid_signature"
        );
        assert_eq!(
            WitnessReady::prepare(&first, &second, second.checkpoint().id(), &[b])
                .unwrap_err()
                .code(),
            "witness_previous_mismatch"
        );
        assert_eq!(
            WitnessReady::prepare(&first, &checked(2, branch(a, b), 2), expected, &[b])
                .unwrap_err()
                .code(),
            "witness_log_mismatch"
        );
        assert_eq!(
            WitnessReady::prepare(&first, &second, expected, &[])
                .unwrap_err()
                .code(),
            "invalid_consistency"
        );
        assert_eq!(
            WitnessReady::prepare(&first, &checked(1, b, 1), expected, &[])
                .unwrap_err()
                .code(),
            "incompatible_authenticated_checkpoints"
        );
        assert_eq!(
            WitnessReady::prepare(&second, &first, second.checkpoint().id(), &[])
                .unwrap_err()
                .code(),
            "invalid_tree_sizes"
        );
        let equal = WitnessReady::prepare(&first, &first, expected, &[]).unwrap();
        assert_eq!(
            verify(&signed, &equal, &public_key(&[2; 32]))
                .unwrap_err()
                .code(),
            "witness_binding_mismatch"
        );
        let empty = checked(0, MerkleHash::empty(), 1);
        assert_eq!(
            WitnessReady::prepare(&empty, &first, empty.checkpoint().id(), &[])
                .unwrap()
                .scope(),
            ConsistencyScope::EmptyPrefix
        );
        assert_eq!(equal.scope(), ConsistencyScope::EqualTree);
    }
}
