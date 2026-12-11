use super::*;
#[cfg(target_os = "linux")]
pub fn init(directory: &str) -> Result<String, Failure> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use zeroize::Zeroizing;
    let mut seed = Zeroizing::new([0u8; 32]);
    File::open("/dev/urandom")
        .map_err(io_error)?
        .read_exact(&mut *seed)
        .map_err(io_error)?;
    let public_key = unimatrix_attestation::public_key(&seed);
    let fingerprint = format!("ed25519:sha256:{:x}", Sha256::digest(public_key));
    let path = Path::new(directory);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(io_error)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_error)?;
    let metadata = serde_json::json!({"schema":"unimatrix.local-node-identity.v1","algorithm":"Ed25519","fingerprint":fingerprint}).to_string();
    for (name, bytes) in [
        ("signing-seed", seed.as_slice()),
        ("public-key", public_key.as_slice()),
        ("identity.json", metadata.as_bytes()),
    ] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(name))
            .map_err(io_error)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io_error)?;
        file.write_all(bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
    }
    File::open(path)
        .map_err(io_error)?
        .sync_all()
        .map_err(io_error)?;
    Ok(serde_json::json!({"schema":"unimatrix.local-node-identity.v1","fingerprint":fingerprint,
        "identity":"created","execution":"not_performed","services_started":false,"operator_independence":"not_established"}).to_string())
}
#[cfg(not(target_os = "linux"))]
pub fn init(_: &str) -> Result<String, Failure> {
    Err(Failure {
        code: "identity_generation_unsupported",
        exit: 3,
    })
}
