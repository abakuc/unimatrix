use crate::{Failure, invalid, io_error, read};
use std::{fs::OpenOptions, io::Write, path::Path};
use unimatrix_attestation as attestation;
use unimatrix_core::{ExpectedCheckInputs, MAX_CHECK_REQUEST};

impl From<attestation::Error> for Failure {
    fn from(error: attestation::Error) -> Self {
        invalid(error.code())
    }
}
fn request(path: &str) -> Result<ExpectedCheckInputs, Failure> {
    Ok(ExpectedCheckInputs::from_json(&read(
        Path::new(path),
        MAX_CHECK_REQUEST,
    )?)?)
}
pub(super) fn create(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io_error)?;
    file.write_all(bytes).map_err(io_error)?;
    file.sync_all().map_err(io_error)
}
#[cfg(target_os = "linux")]
pub(super) fn secret(path: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, Failure> {
    use std::{
        fs,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file()
        || metadata.len() != 32
        || metadata.nlink() != 1
        || metadata.mode() & 0o7077 != 0
        || metadata.uid() != fs::metadata("/proc/self").map_err(io_error)?.uid()
    {
        return Err(invalid("unsafe_signing_key_file"));
    }
    let mut key = zeroize::Zeroizing::new([0; 32]);
    (&file).read_exact(key.as_mut()).map_err(io_error)?;
    let after = file.metadata().map_err(io_error)?;
    if after.len() != 32
        || after.ctime() != metadata.ctime()
        || after.ctime_nsec() != metadata.ctime_nsec()
    {
        return Err(invalid("signing_key_changed"));
    }
    Ok(key)
}
#[cfg(not(target_os = "linux"))]
pub(super) fn secret(_path: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, Failure> {
    Err(Failure {
        code: "unsupported_signing_platform",
        exit: 3,
    })
}
pub fn sign(
    report: &str,
    request_path: &str,
    key_path: &str,
    output: &str,
) -> Result<String, Failure> {
    let payload = read(Path::new(report), attestation::MAX_REPORT)?;
    let expected = request(request_path)?;
    let seed = secret(key_path)?;
    let envelope = attestation::sign_report(&payload, expected, &seed)?;
    create(output, &envelope)?;
    Ok(serde_json::json!({"operation":"signed_supplied_report","expected":expected,
        "execution":"not_performed","mathematical":"not_evaluated","authority":"key_holder_endorsement_only"}).to_string())
}
pub fn public_key(key_path: &str, output: &str) -> Result<String, Failure> {
    let key = secret(key_path)?;
    create(output, &attestation::public_key(&key))?;
    Ok(serde_json::json!({"operation":"public_key_exported","algorithm":"ed25519"}).to_string())
}
pub fn verify(envelope: &str, request_path: &str, public_key: &str) -> Result<String, Failure> {
    let bytes = read(Path::new(envelope), attestation::MAX_ENVELOPE)?;
    let key = read(Path::new(public_key), 32)?;
    let key: [u8; 32] = key.try_into().map_err(|_| invalid("invalid_public_key"))?;
    let expected = request(request_path)?;
    let checked = attestation::verify_report(&bytes, expected, &key)?;
    Ok(serde_json::json!({"schema":"unimatrix.report-signature-check.v1","expected":expected,
        "provenance_signature":"passed","report_sha256":checked.report_sha256(),"execution":"not_performed",
        "results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"},
        "limitations":["signature and binding only","no freshness or revocation evaluation","no organisational acceptance or operator independence"]}).to_string())
}

pub fn sign_checkpoint(payload: &str, key_path: &str, output: &str) -> Result<String, Failure> {
    let checkpoint = unimatrix_core::checkpoint::Checkpoint::from_json(&read(
        Path::new(payload),
        unimatrix_core::checkpoint::MAX_CHECKPOINT,
    )?)?;
    let seed = secret(key_path)?;
    let envelope = attestation::checkpoint::sign(&checkpoint, &seed)?;
    create(output, &envelope)?;
    Ok(serde_json::json!({"operation":"signed_checkpoint_claim","checkpoint":checkpoint.id().to_string(),"execution":"not_performed","mathematical":"not_evaluated","consistency":"not_evaluated"}).to_string())
}
pub fn verify_checkpoint(envelope: &str, log: &str, key_path: &str) -> Result<String, Failure> {
    let log = log.parse()?;
    let key: [u8; 32] = read(Path::new(key_path), 32)?
        .try_into()
        .map_err(|_| invalid("invalid_public_key"))?;
    let checked = attestation::checkpoint::verify(
        &read(Path::new(envelope), attestation::MAX_ENVELOPE)?,
        &log,
        &key,
    )?;
    let checkpoint = checked.checkpoint();
    Ok(serde_json::json!({"schema":"unimatrix.checkpoint-signature-check.v1","checkpoint":checkpoint.id().to_string(),"log":checkpoint.log().to_string(),"root":checkpoint.root().to_string(),"size":checkpoint.size().to_string(),"provenance_signature":"passed","consistency":"not_evaluated","execution":"not_performed","results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}

fn witness_output(
    ready: &attestation::witness::WitnessReady,
    signature: &str,
) -> Result<String, Failure> {
    use unimatrix_core::merkle::ConsistencyScope;
    let scope = match ready.scope() {
        ConsistencyScope::EmptyPrefix => "empty_prefix_only",
        ConsistencyScope::EqualTree => "equal_tree",
        ConsistencyScope::Extension => "append_only_relationship",
    };
    let evidence: serde_json::Value = serde_json::from_slice(ready.evidence())
        .map_err(|_| invalid("invalid_witness_evidence"))?;
    Ok(serde_json::json!({"schema":"unimatrix.witness-check.v1","attestation":ready.id().to_string(),"witness_signature":signature,"consistency":"reproduced_locally","scope":scope,"consistency_evidence":evidence,"operator_independence":"not_established","freshness":"not_established","execution":"not_performed","results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}
pub fn witness_checkpoint(request: &str, key_path: &str, output: &str) -> Result<String, Failure> {
    let ready = attestation::witness::WitnessReady::from_request(&read(
        Path::new(request),
        attestation::witness::MAX_WITNESS_REQUEST,
    )?)?;
    let seed = secret(key_path)?;
    let envelope = attestation::witness::sign(&ready, &seed)?;
    create(output, &envelope)?;
    witness_output(&ready, "created")
}
pub fn verify_witness(envelope: &str, request: &str, key_path: &str) -> Result<String, Failure> {
    let ready = attestation::witness::WitnessReady::from_request(&read(
        Path::new(request),
        attestation::witness::MAX_WITNESS_REQUEST,
    )?)?;
    let key: [u8; 32] = read(Path::new(key_path), 32)?
        .try_into()
        .map_err(|_| invalid("invalid_public_key"))?;
    attestation::witness::verify(
        &read(Path::new(envelope), attestation::MAX_ENVELOPE)?,
        &ready,
        &key,
    )?;
    witness_output(&ready, "passed")
}
