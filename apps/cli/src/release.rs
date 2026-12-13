use crate::{Failure, invalid, io_error, read, signatures};
use std::path::Path;
use unimatrix_attestation::{self as attestation, release};
pub fn sign(path: &str, key: &str, output: &str) -> Result<String, Failure> {
    let manifest = release::Manifest::from_json(&read(Path::new(path), release::MAX_MANIFEST)?)?;
    let seed = signatures::secret(key)?;
    let envelope = release::sign(&manifest, &seed)?;
    signatures::create(output, &envelope)?;
    Ok(serde_json::json!({"operation":"signed_release_inventory_claim","inventory":manifest.id()?.to_string(),"asset_integrity":"not_evaluated","release_authorisation":"not_evaluated","execution":"not_performed"}).to_string())
}
pub fn verify(
    envelope: &str,
    source: &str,
    version: &str,
    key: &str,
    directory: &str,
) -> Result<String, Failure> {
    let key: [u8; 32] = read(Path::new(key), 32)?
        .try_into()
        .map_err(|_| invalid("invalid_public_key"))?;
    let checked = release::verify(
        &read(Path::new(envelope), attestation::MAX_ENVELOPE)?,
        source,
        version,
        &key,
    )?;
    check_assets(checked.manifest(), Path::new(directory))?;
    Ok(serde_json::json!({"schema":"unimatrix.release-check.v1","source":source,"version":version,"inventory":checked.manifest().id()?.to_string(),"assets":checked.manifest().assets().len(),"provenance_signature":"passed","asset_integrity":"passed","release_authorisation":"not_evaluated","build_reproducibility":"not_evaluated","mathematical":"not_evaluated","execution":"not_performed"}).to_string())
}
#[cfg(not(target_os = "linux"))]
fn check_assets(_: &release::Manifest, _: &Path) -> Result<(), Failure> {
    Err(Failure {
        code: "unsupported_release_platform",
        exit: 3,
    })
}
#[cfg(target_os = "linux")]
fn check_assets(manifest: &release::Manifest, directory: &Path) -> Result<(), Failure> {
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeSet,
        fs::{self, OpenOptions},
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if !fs::symlink_metadata(directory).map_err(io_error)?.is_dir() {
        return Err(invalid("unsafe_release_directory"));
    }
    let expected: BTreeSet<_> = manifest
        .assets()
        .iter()
        .map(|a| a.name().to_owned())
        .collect();
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(directory).map_err(io_error)? {
        let name = entry
            .map_err(io_error)?
            .file_name()
            .into_string()
            .map_err(|_| invalid("invalid_release_filename"))?;
        actual.insert(name);
        if actual.len() > 64 {
            return Err(invalid("release_asset_count"));
        }
    }
    if actual != expected {
        return Err(invalid("release_asset_set_mismatch"));
    }
    for asset in manifest.assets() {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000 | 0x800)
            .open(directory.join(asset.name()))
            .map_err(io_error)?;
        let before = file.metadata().map_err(io_error)?;
        if !before.is_file() || before.nlink() != 1 {
            return Err(invalid("unsafe_release_asset"));
        }
        if before.len() != asset.size() {
            return Err(invalid("release_asset_size_mismatch"));
        }
        let mut hasher = Sha256::new();
        let mut buffer = [0; 65536];
        let mut count = 0u64;
        let mut bounded = (&file).take(asset.size() + 1);
        loop {
            let n = bounded.read(&mut buffer).map_err(io_error)?;
            if n == 0 {
                break;
            }
            count += n as u64;
            hasher.update(&buffer[..n]);
        }
        let after = file.metadata().map_err(io_error)?;
        if count != asset.size()
            || before.len() != after.len()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
        {
            return Err(invalid("release_asset_changed"));
        }
        if format!("sha256:{:x}", hasher.finalize()) != asset.digest() {
            return Err(invalid("release_asset_digest_mismatch"));
        }
    }
    Ok(())
}
