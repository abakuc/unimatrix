//! Signature provenance and exact report binding, never reproduced mathematics.
#![forbid(unsafe_code)]
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unimatrix_core::ExpectedCheckInputs;

pub mod checkpoint;
pub mod conflicts;
pub mod decision;
pub mod derivation;
pub mod feed;
pub mod feed_wire;
pub mod policy;
pub mod publication;
pub mod registration;
pub mod release;
pub mod witness;

pub const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.native-lean-replay.v1+json";
pub const MAX_ENVELOPE: usize = 128 * 1024;
pub const MAX_REPORT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(&'static str);
impl Error {
    pub fn code(self) -> &'static str {
        self.0
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}

// DSSE extension fields are ignored; duplicate recognized fields are rejected by Serde.
#[derive(Serialize, Deserialize)]
struct Envelope {
    payload: String,
    #[serde(rename = "payloadType")]
    payload_type: String,
    signatures: Vec<EnvelopeSignature>,
}
#[derive(Serialize, Deserialize)]
struct EnvelopeSignature {
    #[serde(default)]
    keyid: String,
    sig: String,
}
#[derive(Deserialize)]
struct ReportBinding {
    schema: String,
    expected: ExpectedCheckInputs,
}

/// Only a signature and expected-input binding have been checked.
/// The report remains the signer's claim, not fresh execution or policy acceptance.
/// ```compile_fail
/// use unimatrix_attestation::SignatureCheckedReport;
/// let forged = SignatureCheckedReport { payload: vec![], key: [0;32] };
/// ```
#[derive(Debug)]
pub struct SignatureCheckedReport {
    payload: Vec<u8>,
    key: [u8; 32],
    expected: ExpectedCheckInputs,
}
impl SignatureCheckedReport {
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    pub fn public_key(&self) -> &[u8; 32] {
        &self.key
    }
    pub fn report_sha256(&self) -> String {
        format!("{:x}", Sha256::digest(&self.payload))
    }
}
fn binding(payload: &[u8], expected: ExpectedCheckInputs) -> Result<(), Error> {
    if payload.len() > MAX_REPORT {
        return Err(Error("report_limit"));
    }
    let report: ReportBinding =
        serde_json::from_slice(payload).map_err(|_| Error("invalid_report_binding"))?;
    if report.schema != "unimatrix.native-lean-replay.v1" {
        return Err(Error("unsupported_report_schema"));
    }
    if report.expected != expected {
        return Err(Error("report_binding_mismatch"));
    }
    Ok(())
}
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}
fn decode(value: &str) -> Result<Vec<u8>, Error> {
    for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(value) {
            return Ok(bytes);
        }
    }
    Err(Error("invalid_base64"))
}
/// Decode a bounded base64 transport without changing the signed envelope bytes.
pub fn decode_envelope_transport(text: &str) -> Result<Vec<u8>, Error> {
    if text.len() > MAX_ENVELOPE * 4 / 3 + 4 {
        return Err(Error("envelope_limit"));
    }
    let bytes = decode(text)?;
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error("envelope_limit"));
    }
    Ok(bytes)
}
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Explicit key-holder endorsement of supplied bytes. Does not reproduce the report.
pub fn sign_report(
    payload: &[u8],
    expected: ExpectedCheckInputs,
    seed: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    binding(payload, expected)?;
    sign_payload(payload, PAYLOAD_TYPE, seed)
}
fn sign_payload(payload: &[u8], payload_type: &str, seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let key = SigningKey::from_bytes(seed);
    let signature = key.sign(&pae(payload_type, payload));
    let envelope = Envelope {
        payload: STANDARD.encode(payload),
        payload_type: payload_type.into(),
        signatures: vec![EnvelopeSignature {
            keyid: format!(
                "ed25519:sha256:{:x}",
                Sha256::digest(key.verifying_key().to_bytes())
            ),
            sig: STANDARD.encode(signature.to_bytes()),
        }],
    };
    serde_json::to_vec(&envelope).map_err(|_| Error("invalid_envelope"))
}

/// The trusted key and expected inputs must be selected independently of the envelope.
pub fn verify_report(
    bytes: &[u8],
    expected: ExpectedCheckInputs,
    key: &[u8; 32],
) -> Result<SignatureCheckedReport, Error> {
    let payload = verify_payload(bytes, PAYLOAD_TYPE, key)?;
    binding(&payload, expected)?;
    Ok(SignatureCheckedReport {
        payload,
        key: *key,
        expected,
    })
}
fn verify_payload(bytes: &[u8], payload_type: &str, key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error("envelope_limit"));
    }
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| Error("invalid_envelope"))?;
    if envelope.payload_type != payload_type {
        return Err(Error("unsupported_payload_type"));
    }
    if envelope.signatures.is_empty() || envelope.signatures.len() > 16 {
        return Err(Error("signature_count_limit"));
    }
    let payload = decode(&envelope.payload)?;
    if payload.len() > MAX_REPORT {
        return Err(Error("report_limit"));
    }
    let key_value = VerifyingKey::from_bytes(key).map_err(|_| Error("invalid_public_key"))?;
    if key_value.is_weak() {
        return Err(Error("weak_public_key"));
    }
    let message = pae(&envelope.payload_type, &payload);
    let mut matched = false;
    for candidate in envelope.signatures {
        if candidate.keyid.len() > 256 {
            return Err(Error("key_hint_limit"));
        }
        let signature = Signature::from_slice(&decode(&candidate.sig)?)
            .map_err(|_| Error("invalid_signature_encoding"))?;
        matched |= key_value.verify_strict(&message, &signature).is_ok();
    }
    if !matched {
        return Err(Error("invalid_signature"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use unimatrix_core::*;
    pub(super) fn expected() -> ExpectedCheckInputs {
        ExpectedCheckInputs {
            package: PackageId::of(b"package").unwrap(),
            proof: ProofId::of(b"proof").unwrap(),
            statement: StatementId::of(b"statement").unwrap(),
            policy: PolicyId::of(b"policy").unwrap(),
            configuration: ConfigurationId::of(b"configuration").unwrap(),
            dependencies: DependencyId::of(b"dependencies").unwrap(),
            toolchain: ToolchainId::of(b"toolchain").unwrap(),
        }
    }
    pub(super) fn report() -> Vec<u8> {
        serde_json::json!({"schema":"unimatrix.native-lean-replay.v1","expected":expected(),
        "results":{"mathematical":"asserted claim, not evaluated here"}})
        .to_string()
        .into_bytes()
    }
    #[test]
    fn signature_and_binding_are_separate_from_claims() {
        let r = report();
        let key = public_key(&[7; 32]);
        let signed = sign_report(&r, expected(), &[7; 32]).unwrap();
        let verified = verify_report(&signed, expected(), &key).unwrap();
        assert_eq!(verified.payload(), r);
        assert_eq!(verified.public_key(), &key);
        assert_eq!(
            verify_report(&signed, expected(), &public_key(&[8; 32]))
                .unwrap_err()
                .code(),
            "invalid_signature"
        );
        let mut mismatch = expected();
        mismatch.package = PackageId::of(b"other").unwrap();
        assert_eq!(
            verify_report(&signed, mismatch, &key).unwrap_err().code(),
            "report_binding_mismatch"
        );
        let mut envelope: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        envelope["payload"] = STANDARD.encode(b"changed").into();
        assert_eq!(
            verify_report(&serde_json::to_vec(&envelope).unwrap(), expected(), &key)
                .unwrap_err()
                .code(),
            "invalid_signature"
        );
    }
    #[test]
    fn dsse_extensions_and_key_hints_have_no_authority() {
        let r = report();
        let key = public_key(&[7; 32]);
        let signed = sign_report(&r, expected(), &[7; 32]).unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        envelope["unrecognized"] = "ignored by DSSE".into();
        envelope["signatures"][0]["keyid"] = "untrusted hint for somebody else".into();
        let signature = decode(envelope["signatures"][0]["sig"].as_str().unwrap()).unwrap();
        for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            envelope["payload"] = engine.encode(&r).into();
            envelope["signatures"][0]["sig"] = engine.encode(&signature).into();
            assert_eq!(
                verify_report(&serde_json::to_vec(&envelope).unwrap(), expected(), &key)
                    .unwrap()
                    .payload(),
                r
            );
        }
        envelope["payloadType"] = "application/json".into();
        assert_eq!(
            verify_report(&serde_json::to_vec(&envelope).unwrap(), expected(), &key)
                .unwrap_err()
                .code(),
            "unsupported_payload_type"
        );
    }
    #[test]
    fn malformed_and_weak_inputs_fail_closed() {
        let signed = sign_report(&report(), expected(), &[7; 32]).unwrap();
        let key = public_key(&[7; 32]);
        assert_eq!(
            verify_report(&vec![b' '; MAX_ENVELOPE + 1], expected(), &key)
                .unwrap_err()
                .code(),
            "envelope_limit"
        );
        let duplicate =
            String::from_utf8(signed.clone())
                .unwrap()
                .replacen('{', "{\"payload\":\"\",", 1);
        assert_eq!(
            verify_report(duplicate.as_bytes(), expected(), &key)
                .unwrap_err()
                .code(),
            "invalid_envelope"
        );
        let mut weak = [0; 32];
        weak[0] = 1;
        assert_eq!(
            verify_report(&signed, expected(), &weak)
                .unwrap_err()
                .code(),
            "weak_public_key"
        );
        let mut envelope: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        envelope["signatures"][0]["sig"] = "???".into();
        assert_eq!(
            verify_report(&serde_json::to_vec(&envelope).unwrap(), expected(), &key)
                .unwrap_err()
                .code(),
            "invalid_base64"
        );
        envelope["signatures"] = serde_json::json!([]);
        assert_eq!(
            verify_report(&serde_json::to_vec(&envelope).unwrap(), expected(), &key)
                .unwrap_err()
                .code(),
            "signature_count_limit"
        );
    }
    #[test]
    fn pae_uses_byte_lengths_and_standard_framing() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
        assert_eq!(pae("é", b"x"), "DSSEv1 2 é 1 x".as_bytes());
    }
}
