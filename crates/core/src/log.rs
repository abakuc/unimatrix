//! Bounded immutable local history snapshots; no publication or persistent service.
use crate::{
    Error, MAX_OBJECT,
    checkpoint::{Checkpoint, LogId},
    merkle::MerkleHash,
    wire::Reader,
};
pub const MAX_LOG: usize = 16 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 4096;
const MAGIC: &[u8; 6] = b"UMLG\0\x01";
#[derive(Debug)]
pub struct LogSnapshot {
    log: LogId,
    entries: Vec<Vec<u8>>,
    leaves: Vec<MerkleHash>,
    encoded_size: usize,
    count: u16,
}
impl LogSnapshot {
    pub fn new(log: LogId) -> Self {
        Self {
            log,
            entries: Vec::new(),
            leaves: Vec::new(),
            encoded_size: 76,
            count: 0,
        }
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_inner(bytes).map_err(|e| match e.code() {
            "truncated_bundle" => Error("truncated_log_snapshot"),
            "bundle_limit" => Error("log_limit"),
            _ => e,
        })
    }
    fn decode_inner(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_LOG {
            return Err(Error("log_limit"));
        }
        let mut r = Reader { bytes, offset: 0 };
        if r.take(6)? != MAGIC {
            return Err(Error("unsupported_log_snapshot"));
        }
        let log = std::str::from_utf8(r.take(68)?)
            .map_err(|_| Error("invalid_log_id"))?
            .parse()?;
        let count = r.u16()?;
        if count > MAX_ENTRIES {
            return Err(Error("log_entry_count_limit"));
        }
        let mut snapshot = Self::new(log);
        for _ in 0..count {
            let len = r.u32()?;
            if len > MAX_OBJECT {
                return Err(Error("log_entry_limit"));
            }
            let entry = r.take(len)?.to_vec();
            snapshot.leaves.push(MerkleHash::leaf(&entry)?);
            snapshot.entries.push(entry);
        }
        if r.offset != bytes.len() {
            return Err(Error("trailing_log_bytes"));
        }
        snapshot.encoded_size = bytes.len();
        snapshot.count = u16::try_from(count).map_err(|_| Error("log_entry_count_limit"))?;
        Ok(snapshot)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::with_capacity(self.encoded_size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(self.log.to_string().as_bytes());
        bytes.extend_from_slice(
            &u16::try_from(self.entries.len())
                .map_err(|_| Error("log_entry_count_limit"))?
                .to_be_bytes(),
        );
        for entry in &self.entries {
            bytes.extend_from_slice(
                &u32::try_from(entry.len())
                    .map_err(|_| Error("log_entry_limit"))?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(entry);
        }
        Ok(bytes)
    }
    pub fn append(
        &self,
        expected_root: MerkleHash,
        expected_size: u64,
        entry: &[u8],
    ) -> Result<Self, Error> {
        if self.size() != expected_size || self.root() != expected_root {
            return Err(Error("log_parent_mismatch"));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(Error("log_entry_count_limit"));
        }
        if entry.len() > MAX_OBJECT {
            return Err(Error("log_entry_limit"));
        }
        let size = self
            .encoded_size
            .checked_add(4)
            .and_then(|n| n.checked_add(entry.len()))
            .ok_or(Error("log_limit"))?;
        if size > MAX_LOG {
            return Err(Error("log_limit"));
        }
        let mut entries = self.entries.clone();
        entries.push(entry.to_vec());
        let mut leaves = self.leaves.clone();
        leaves.push(MerkleHash::leaf(entry)?);
        Ok(Self {
            log: self.log.clone(),
            entries,
            leaves,
            encoded_size: size,
            count: self
                .count
                .checked_add(1)
                .ok_or(Error("log_entry_count_limit"))?,
        })
    }
    pub fn log(&self) -> &LogId {
        &self.log
    }
    pub fn size(&self) -> u64 {
        u64::from(self.count)
    }
    pub fn root(&self) -> MerkleHash {
        root(&self.leaves)
    }
    pub fn entry(&self, index: usize) -> Option<&[u8]> {
        self.entries.get(index).map(Vec::as_slice)
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        Checkpoint::from_json(&serde_json::to_vec(&serde_json::json!({"log":self.log.to_string(),"root":self.root().to_string(),"schema":"unimatrix.checkpoint.v1","size":self.size()})).map_err(|_|Error("invalid_checkpoint"))?)
    }
    pub fn inclusion(&self, index: u64) -> Result<Vec<MerkleHash>, Error> {
        let index = usize::try_from(index).map_err(|_| Error("invalid_leaf_index"))?;
        if index >= self.leaves.len() {
            return Err(Error("invalid_leaf_index"));
        }
        Ok(inclusion(&self.leaves, index))
    }
    pub fn consistency(&self, first_size: u64) -> Result<Vec<MerkleHash>, Error> {
        let first = usize::try_from(first_size).map_err(|_| Error("invalid_tree_sizes"))?;
        if first > self.leaves.len() {
            return Err(Error("invalid_tree_sizes"));
        }
        if first == 0 || first == self.leaves.len() {
            return Ok(Vec::new());
        }
        Ok(consistency(&self.leaves, first, true))
    }
    pub fn prefix_root(&self, size: u64) -> Result<MerkleHash, Error> {
        let size = usize::try_from(size).map_err(|_| Error("invalid_tree_sizes"))?;
        Ok(root(
            self.leaves.get(..size).ok_or(Error("invalid_tree_sizes"))?,
        ))
    }
}
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}
fn root(leaves: &[MerkleHash]) -> MerkleHash {
    match leaves.len() {
        0 => MerkleHash::empty(),
        1 => leaves[0],
        n => {
            let k = split(n);
            MerkleHash::parent(root(&leaves[..k]), root(&leaves[k..]))
        }
    }
}
fn inclusion(leaves: &[MerkleHash], i: usize) -> Vec<MerkleHash> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    if i < k {
        let mut p = inclusion(&leaves[..k], i);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = inclusion(&leaves[k..], i - k);
        p.push(root(&leaves[..k]));
        p
    }
}
fn consistency(leaves: &[MerkleHash], first: usize, known: bool) -> Vec<MerkleHash> {
    if first == leaves.len() {
        return if known {
            Vec::new()
        } else {
            vec![root(leaves)]
        };
    }
    let k = split(leaves.len());
    if first <= k {
        let mut p = consistency(&leaves[..k], first, known);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = consistency(&leaves[k..], first - k, false);
        p.push(root(&leaves[..k]));
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{verify_consistency, verify_inclusion};
    fn empty() -> LogSnapshot {
        LogSnapshot::new(format!("log:{:064x}", 1).parse().unwrap())
    }
    #[test]
    fn append_preserves_parent_and_generates_verifiable_paths() {
        let mut snapshot = empty();
        let mut roots = vec![snapshot.root()];
        for n in 1u64..=65 {
            let old = snapshot.encode().unwrap();
            let next = snapshot
                .append(snapshot.root(), snapshot.size(), &n.to_be_bytes())
                .unwrap();
            assert_eq!(snapshot.encode().unwrap(), old);
            assert_eq!(next.size(), n);
            assert_eq!(next.prefix_root(n - 1).unwrap(), snapshot.root());
            let encoded = next.encode().unwrap();
            snapshot = LogSnapshot::decode(&encoded).unwrap();
            assert_eq!(snapshot.encode().unwrap(), encoded);
            for i in 0..n {
                let leaf =
                    MerkleHash::leaf(snapshot.entry(usize::try_from(i).unwrap()).unwrap()).unwrap();
                verify_inclusion(leaf, i, n, snapshot.root(), &snapshot.inclusion(i).unwrap())
                    .unwrap();
            }
            for i in 0..n {
                verify_consistency(
                    i,
                    n,
                    roots[usize::try_from(i).unwrap()],
                    snapshot.root(),
                    &snapshot.consistency(i).unwrap(),
                )
                .unwrap();
            }
            roots.push(snapshot.root());
            assert_eq!(snapshot.checkpoint().unwrap().root(), snapshot.root());
        }
    }
    #[test]
    fn malformed_and_wrong_parent_inputs_fail_closed() {
        let snapshot = empty();
        let bytes = snapshot.encode().unwrap();
        assert_eq!(bytes.len(), 76);
        for n in 0..bytes.len() {
            assert_eq!(
                LogSnapshot::decode(&bytes[..n]).unwrap_err().code(),
                "truncated_log_snapshot"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            LogSnapshot::decode(&trailing).unwrap_err().code(),
            "trailing_log_bytes"
        );
        assert_eq!(
            snapshot
                .append(snapshot.root(), 1, b"entry")
                .unwrap_err()
                .code(),
            "log_parent_mismatch"
        );
        assert_eq!(
            snapshot
                .append(MerkleHash::leaf(b"wrong").unwrap(), 0, b"entry")
                .unwrap_err()
                .code(),
            "log_parent_mismatch"
        );
        assert!(
            snapshot
                .append(snapshot.root(), 0, &vec![0; MAX_OBJECT + 1])
                .is_err()
        );
        assert!(snapshot.inclusion(0).is_err());
        assert!(snapshot.consistency(1).is_err());
        assert!(snapshot.prefix_root(u64::MAX).is_err());
        let mut count = bytes.clone();
        count[74..76].copy_from_slice(&4097u16.to_be_bytes());
        assert_eq!(
            LogSnapshot::decode(&count).unwrap_err().code(),
            "log_entry_count_limit"
        );
        assert!(LogSnapshot::decode(&vec![0; MAX_LOG + 1]).is_err());
    }
}
