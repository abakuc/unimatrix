//! Detached snapshot provenance. Key selection and currency remain operator inputs.
use crate::{Error, Signature, VerifyingKey, policy::PublicKey};

pub fn verify_pin(pin: &str, public_key: &str, signature: &str) -> Result<(), Error> {
    if pin.len() != 71
        || !pin.starts_with("sha256:")
        || !lower_hex(&pin[7..])
        || public_key.len() != 64
        || signature.len() != 128
        || !lower_hex(signature)
    {
        return Err(Error("invalid_pin_signature_input"));
    }
    let key = PublicKey::parse(&format!("ed25519:{public_key}"))?;
    let vk = VerifyingKey::from_bytes(key.bytes()).map_err(|_| Error("invalid_public_key"))?;
    let mut raw = [0u8; 64];
    for (i, byte) in raw.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&signature[2 * i..2 * i + 2], 16)
            .map_err(|_| Error("invalid_signature_encoding"))?;
    }
    let sig = Signature::from_slice(&raw).map_err(|_| Error("invalid_signature_encoding"))?;
    vk.verify_strict(format!("por-v1\n{pin}").as_bytes(), &sig)
        .map_err(|_| Error("invalid_signature"))
}

fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Signer, SigningKey};
    use std::fmt::Write;

    #[test]
    fn scoped_message_and_signer() {
        let seed = [23; 32];
        let key = SigningKey::from_bytes(&seed);
        let pin = format!("sha256:{}", "a".repeat(64));
        let public = crate::policy::key_text(&crate::public_key(&seed));
        let public = &public[8..];
        let mut signature = String::new();
        for byte in key.sign(format!("por-v1\n{pin}").as_bytes()).to_bytes() {
            write!(signature, "{byte:02x}").unwrap();
        }
        verify_pin(&pin, public, &signature).unwrap();
        assert!(verify_pin(&format!("sha256:{}", "b".repeat(64)), public, &signature).is_err());
        assert!(verify_pin(&pin, &"0".repeat(64), &signature).is_err());
        assert!(verify_pin(&pin, public, &signature[..126]).is_err());
    }
}
