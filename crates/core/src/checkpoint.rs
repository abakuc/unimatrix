//! Immutable checkpoint claims, separate from signatures and consistency.
use crate::{CheckpointId, Error, merkle::MerkleHash};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
pub const MAX_CHECKPOINT: usize = 4096;
const SCHEMA: &str = "unimatrix.checkpoint.v1";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogId(String);
impl FromStr for LogId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let suffix = s.strip_prefix("log:").ok_or(Error("invalid_log_id"))?;
        if suffix.len() != 64
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_log_id"));
        }
        Ok(Self(s.to_owned()))
    }
}
impl fmt::Display for LogId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    log: String,
    root: String,
    schema: String,
    size: u64,
}
#[derive(Debug)]
pub struct Checkpoint {
    log: LogId,
    root: MerkleHash,
    size: u64,
    canonical: Vec<u8>,
    id: CheckpointId,
}
impl Checkpoint {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CHECKPOINT {
            return Err(Error("checkpoint_limit"));
        }
        let doc: Document =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_checkpoint"))?;
        if doc.schema != SCHEMA {
            return Err(Error("unsupported_checkpoint"));
        }
        let log: LogId = doc.log.parse()?;
        let root: MerkleHash = doc.root.parse()?;
        if doc.size == 0 && root != MerkleHash::empty() {
            return Err(Error("invalid_empty_root"));
        }
        let canonical = serde_json::to_vec(&doc).map_err(|_| Error("invalid_checkpoint"))?;
        let id = CheckpointId::of(&canonical)?;
        Ok(Self {
            log,
            root,
            size: doc.size,
            canonical,
            id,
        })
    }
    pub fn from_canonical(bytes: &[u8]) -> Result<Self, Error> {
        let checkpoint = Self::from_json(bytes)?;
        if checkpoint.canonical != bytes {
            return Err(Error("noncanonical_checkpoint"));
        }
        Ok(checkpoint)
    }
    pub fn id(&self) -> CheckpointId {
        self.id
    }
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
    pub fn log(&self) -> &LogId {
        &self.log
    }
    pub fn root(&self) -> MerkleHash {
        self.root
    }
    pub fn size(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn doc() -> Document {
        Document {
            log: format!("log:{:064x}", 1),
            root: MerkleHash::empty().to_string(),
            schema: SCHEMA.into(),
            size: 0,
        }
    }
    #[test]
    fn canonical_identity_and_validation() {
        let bytes = serde_json::to_vec(&doc()).unwrap();
        let c = Checkpoint::from_canonical(&bytes).unwrap();
        assert_eq!(c.id().object_id().kind(), crate::Kind::Checkpoint);
        assert!(c.id().to_string().parse::<crate::ProofId>().is_err());
        let pretty = serde_json::to_vec_pretty(&doc()).unwrap();
        assert_eq!(Checkpoint::from_json(&pretty).unwrap().id(), c.id());
        assert_eq!(
            Checkpoint::from_canonical(&pretty).unwrap_err().code(),
            "noncanonical_checkpoint"
        );
        let duplicate = String::from_utf8(bytes)
            .unwrap()
            .replacen('{', "{\"size\":0,", 1);
        assert!(Checkpoint::from_json(duplicate.as_bytes()).is_err());
        let mut d = doc();
        d.size = u64::MAX;
        let c = Checkpoint::from_json(&serde_json::to_vec(&d).unwrap()).unwrap();
        assert_eq!(c.size(), u64::MAX);
        d.log = "log:00".into();
        assert!(Checkpoint::from_json(&serde_json::to_vec(&d).unwrap()).is_err());
        assert!(Checkpoint::from_json(&vec![b' '; MAX_CHECKPOINT + 1]).is_err());
    }
}
