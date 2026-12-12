//! Checkpoint signatures authenticate claims, not a witnessed or consistent history.
use crate::{Error, sign_payload, verify_payload};
use unimatrix_core::checkpoint::{Checkpoint, LogId};
pub const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.checkpoint.v1+json";
#[derive(Debug)]
pub struct SignatureCheckedCheckpoint {
    checkpoint: Checkpoint,
    key: [u8; 32],
}
impl SignatureCheckedCheckpoint {
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    pub fn public_key(&self) -> &[u8; 32] {
        &self.key
    }
}
pub fn sign(checkpoint: &Checkpoint, seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign_payload(checkpoint.canonical(), PAYLOAD_TYPE, seed)
}
pub fn verify(
    bytes: &[u8],
    expected_log: &LogId,
    key: &[u8; 32],
) -> Result<SignatureCheckedCheckpoint, Error> {
    let payload = verify_payload(bytes, PAYLOAD_TYPE, key)?;
    let checkpoint = Checkpoint::from_canonical(&payload).map_err(|e| Error(e.code()))?;
    if checkpoint.log() != expected_log {
        return Err(Error("checkpoint_log_mismatch"));
    }
    Ok(SignatureCheckedCheckpoint {
        checkpoint,
        key: *key,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{public_key, verify_report};
    use unimatrix_core::merkle::MerkleHash;
    fn payload() -> Vec<u8> {
        serde_json::json!({"log":format!("log:{:064x}",1),"root":MerkleHash::empty().to_string(),"schema":"unimatrix.checkpoint.v1","size":0}).to_string().into_bytes()
    }
    #[test]
    fn signature_binding_and_payload_domains() {
        let checkpoint = Checkpoint::from_json(&payload()).unwrap();
        let envelope = sign(&checkpoint, &[1; 32]).unwrap();
        let key = public_key(&[1; 32]);
        let result = verify(&envelope, checkpoint.log(), &key).unwrap();
        assert_eq!(result.checkpoint().id(), checkpoint.id());
        assert_eq!(
            verify(&envelope, &format!("log:{:064x}", 2).parse().unwrap(), &key)
                .unwrap_err()
                .code(),
            "checkpoint_log_mismatch"
        );
        assert_eq!(
            verify(&envelope, checkpoint.log(), &public_key(&[2; 32]))
                .unwrap_err()
                .code(),
            "invalid_signature"
        );
        assert_eq!(
            verify_report(&envelope, crate::tests::expected(), &key)
                .unwrap_err()
                .code(),
            "unsupported_payload_type"
        );
        let report =
            crate::sign_report(&crate::tests::report(), crate::tests::expected(), &[1; 32])
                .unwrap();
        assert_eq!(
            verify(&report, checkpoint.log(), &key).unwrap_err().code(),
            "unsupported_payload_type"
        );
    }
    #[test]
    fn valid_signature_cannot_bypass_canonicality() {
        let checkpoint = Checkpoint::from_json(&payload()).unwrap();
        let key = public_key(&[1; 32]);
        let mut noncanonical = checkpoint.canonical().to_vec();
        noncanonical.push(b'\n');
        let signed = sign_payload(&noncanonical, PAYLOAD_TYPE, &[1; 32]).unwrap();
        assert_eq!(
            verify(&signed, checkpoint.log(), &key).unwrap_err().code(),
            "noncanonical_checkpoint"
        );
        let mut doc: serde_json::Value = serde_json::from_slice(&payload()).unwrap();
        doc["root"] = MerkleHash::leaf(b"wrong").unwrap().to_string().into();
        let signed =
            sign_payload(&serde_json::to_vec(&doc).unwrap(), PAYLOAD_TYPE, &[1; 32]).unwrap();
        assert_eq!(
            verify(&signed, checkpoint.log(), &key).unwrap_err().code(),
            "invalid_empty_root"
        );
    }
}
