//! Profile 1. Transport and durable storage are external. No response can
//! replace the host's log, signer, policy, registry, or committed cursor.
use crate::{
    Error,
    feed::{CAPACITY, CheckedPrefix, Entry, PAGE_LIMIT, StagedPrefix},
    publication::RegistryId,
};
use serde::Deserialize;
use unimatrix_core::{CheckpointId, PackageId, PolicyId, checkpoint::LogId, merkle::MerkleHash};

pub const CONTROL_LIMIT: usize = 256 * 1024;
fn object<'a, T: Deserialize<'a>>(raw: &'a [u8]) -> Result<T, Error> {
    if raw.len() > CONTROL_LIMIT {
        return Err(Error("feed_control_limit"));
    }
    if raw.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error("feed_control_object"));
    }
    serde_json::from_slice(raw).map_err(|_| Error("invalid_feed_control"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capabilities {
    schema: String,
    registry: String,
    publication_policy: PolicyId,
    max_packet_bytes: u64,
    max_bundle_bytes: u64,
    max_packages: u64,
    operations: Vec<String>,
    proof_execution: bool,
    private_tenants: bool,
    registration_schema: String,
    registration_enabled: bool,
    log: String,
    page_limit: usize,
    capacity: u64,
    hints: bool,
}

pub struct Negotiated<'a> {
    anchor: &'a CheckedPrefix,
}
impl<'a> Negotiated<'a> {
    /// Call only with bytes delivered under the selected origin and profile.
    pub fn open(
        anchor: &'a CheckedPrefix,
        registry: &RegistryId,
        policy: PolicyId,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        let c: Capabilities = object(bytes)?;
        let log = c.log.parse::<LogId>().map_err(|e| Error(e.code()))?;
        if c.schema != "unimatrix.registry-capabilities.v1"
            || c.registry != registry.as_str()
            || c.publication_policy != policy
            || &log != anchor.snapshot().log()
            || c.capacity != CAPACITY
            || c.page_limit != PAGE_LIMIT
            || c.hints
            || c.proof_execution
            || c.private_tenants
            || !(1..=24 * 1024 * 1024).contains(&c.max_packet_bytes)
            || !(1..=16 * 1024 * 1024).contains(&c.max_bundle_bytes)
            || !(1..=CAPACITY).contains(&c.max_packages)
            || c.registration_schema != "/registrations/schema"
            || !c.operations.iter().any(|op| op == "retrieve")
        {
            return Err(Error("feed_capabilities_mismatch"));
        }
        // Registration, even if present, grants no publication or retrieval rights.
        let _ = c.registration_enabled;
        Ok(Self { anchor })
    }
    pub fn begin(
        &self,
        target: CheckpointId,
        envelope: &[u8],
        proof: &[u8],
    ) -> Result<Pull, Error> {
        let extension: Extension = object(proof)?;
        if extension.old != self.anchor.checkpoint().id() || extension.target != target {
            return Err(Error("feed_anchor_mismatch"));
        }
        let path = hashes(extension.path, 65)?;
        let staged = self.anchor.stage(envelope, &path)?;
        // Bind the signed identity even on an empty or equal-size transfer.
        if staged.target_id() != target {
            return Err(Error("feed_target_mismatch"));
        }
        Ok(Pull { staged, target })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Extension {
    old: CheckpointId,
    target: CheckpointId,
    path: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    target: CheckpointId,
    entries: Vec<StrictRow>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    index: u64,
    package: PackageId,
    path: Vec<String>,
}

fn hashes(path: Vec<String>, limit: usize) -> Result<Vec<MerkleHash>, Error> {
    if path.len() > limit {
        return Err(Error("merkle_path_limit"));
    }
    path.iter()
        .map(|s| s.parse::<MerkleHash>().map_err(|e| Error(e.code())))
        .collect()
}

/// A consuming page check. Persist original input bytes separately. On restart
/// reconstruct from the last committed anchor and replay every staged page.
pub struct Pull {
    staged: StagedPrefix,
    target: CheckpointId,
}
impl Pull {
    pub fn next_index(&self) -> u64 {
        self.staged.next_index()
    }
    pub fn accept(self, start: u64, count: usize, bytes: &[u8]) -> Result<Self, Error> {
        if start != self.next_index() || !(1..=PAGE_LIMIT).contains(&count) {
            return Err(Error("feed_page_bounds"));
        }
        let page: Page = object(bytes)?;
        if page.target != self.target || page.entries.len() != count {
            return Err(Error("feed_page_mismatch"));
        }
        let rows = page
            .entries
            .into_iter()
            .map(|StrictRow(row)| {
                let path = hashes(row.path, 64)?;
                Ok((row.index, row.package, path))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let entries = rows
            .iter()
            .map(|(index, package, path)| Entry {
                index: *index,
                package: *package,
                path,
            })
            .collect::<Vec<_>>();
        Ok(Self {
            staged: self.staged.page(self.target, &entries)?,
            target: self.target,
        })
    }
    pub fn finish(self) -> Result<CheckedPrefix, Error> {
        self.staged.finish()
    }
}

// Derived structs also accept positional arrays. Constrain nested entries to
// maps without collecting a generic JSON value that could hide duplicate keys.
struct StrictRow(Row);
impl<'de> Deserialize<'de> for StrictRow {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectOnly;
        impl<'de> serde::de::Visitor<'de> for ObjectOnly {
            type Value = StrictRow;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("feed entry object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                Row::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(StrictRow)
            }
        }
        d.deserialize_map(ObjectOnly)
    }
}
