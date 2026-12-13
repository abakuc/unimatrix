//! Authenticated release inventory; not build reproduction or release authority.
use crate::{Error, sign_payload, verify_payload};
use serde::{Deserialize, Serialize};
use unimatrix_core::{EvidenceId, merkle::MerkleHash};
pub const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.release.v1+json";
pub const MAX_MANIFEST: usize = 64 * 1024;
pub const MAX_ASSET: u64 = 512 * 1024 * 1024;
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    NativeLinuxX86_64,
    BrowserWasm,
    SourceArchive,
    Metadata,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    name: String,
    role: Role,
    sha256: String,
    size: u64,
}
impl Asset {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn digest(&self) -> &str {
        &self.sha256
    }
    pub fn size(&self) -> u64 {
        self.size
    }
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    assets: Vec<Asset>,
    schema: String,
    source: String,
    version: String,
}
#[derive(Debug)]
pub struct Manifest {
    document: Document,
    canonical: Vec<u8>,
}
fn token(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl Manifest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MANIFEST {
            return Err(Error("release_manifest_limit"));
        }
        let document: Document =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_release_manifest"))?;
        if document.schema != "unimatrix.release.v1" {
            return Err(Error("unsupported_release_schema"));
        }
        if document.source.len() != 40
            || !document
                .source
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !token(&document.version, 64)
        {
            return Err(Error("invalid_release_binding"));
        }
        if document.assets.is_empty() || document.assets.len() > 64 {
            return Err(Error("release_asset_count"));
        }
        if document.assets.windows(2).any(|w| w[0].name >= w[1].name) {
            return Err(Error("release_assets_not_unique_sorted"));
        }
        for a in &document.assets {
            if !token(&a.name, 128) || a.size > MAX_ASSET {
                return Err(Error("invalid_release_asset"));
            }
            a.sha256
                .parse::<MerkleHash>()
                .map_err(|_| Error("invalid_release_digest"))?;
        }
        let canonical =
            serde_json::to_vec(&document).map_err(|_| Error("invalid_release_manifest"))?;
        Ok(Self {
            document,
            canonical,
        })
    }
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
    pub fn assets(&self) -> &[Asset] {
        &self.document.assets
    }
    pub fn id(&self) -> Result<EvidenceId, Error> {
        EvidenceId::of(&self.canonical).map_err(|e| Error(e.code()))
    }
}
#[derive(Debug)]
pub struct SignatureCheckedRelease {
    manifest: Manifest,
}
impl SignatureCheckedRelease {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}
pub fn sign(manifest: &Manifest, seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign_payload(manifest.canonical(), PAYLOAD_TYPE, seed)
}
pub fn verify(
    bytes: &[u8],
    source: &str,
    version: &str,
    key: &[u8; 32],
) -> Result<SignatureCheckedRelease, Error> {
    let payload = verify_payload(bytes, PAYLOAD_TYPE, key)?;
    let manifest = Manifest::from_json(&payload)?;
    if manifest.canonical() != payload {
        return Err(Error("noncanonical_release_manifest"));
    }
    if manifest.document.source != source || manifest.document.version != version {
        return Err(Error("release_binding_mismatch"));
    }
    Ok(SignatureCheckedRelease { manifest })
}
