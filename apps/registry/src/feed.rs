//! Profile 1 read bodies for an externally authorised public log.
//! No listener or publication rights. The host selects two visible prefixes
//! for the same destination after checking disclosure, policy and quotas.
//! Keep this projection separate from registration, staging and private packets.
use crate::Error;
use serde_json::{Value, json};
use unimatrix_attestation::{
    feed::{CAPACITY, CheckedPrefix, PAGE_LIMIT},
    feed_wire::CONTROL_LIMIT,
    publication::RegistryId,
};
use unimatrix_core::{CheckpointId, PackageId, PolicyId, merkle::MerkleHash};

fn encode(value: Value) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(&value).map_err(|_| Error("invalid_feed_response"))?;
    if bytes.len() > CONTROL_LIMIT {
        return Err(Error("feed_control_limit"));
    }
    Ok(bytes)
}
fn hashes(path: &[MerkleHash]) -> Vec<String> {
    path.iter().map(ToString::to_string).collect()
}

/// A snapshot of a single negotiated pull. Never substitute a newer target
/// between pages. A successful response is still untrusted at the receiver.
pub struct ReadWindow<'a> {
    old: &'a CheckedPrefix,
    target: &'a CheckedPrefix,
    proof: Vec<MerkleHash>,
}

impl<'a> ReadWindow<'a> {
    /// Call only after selecting both prefixes from the authorised visible
    /// history. Reverify the target under the old log and signer, including
    /// the extension relationship. Individual signature checks are insufficient.
    pub fn open(
        profile: &[&[u8]],
        old: &'a CheckedPrefix,
        target: &'a CheckedPrefix,
    ) -> Result<Self, Error> {
        Self::negotiate(profile)?;
        let proof = target.snapshot().consistency(old.snapshot().size())?;
        old.stage(target.envelope(), &proof)?;
        Ok(Self { old, target, proof })
    }

    /// Require the complete list of received profile header values.
    fn negotiate(values: &[&[u8]]) -> Result<(), Error> {
        if values.len() != 1 || values[0] != b"1" {
            return Err(Error("unsupported_feed_profile"));
        }
        Ok(())
    }
    pub fn capabilities(&self, registry: &RegistryId, policy: PolicyId) -> Result<Vec<u8>, Error> {
        encode(json!({
            "schema":"unimatrix.registry-capabilities.v1","registry":registry.as_str(),
            "publication_policy":policy,"log":self.target.snapshot().log().to_string(),
            "page_limit":PAGE_LIMIT,"capacity":CAPACITY,"hints":false,
            "max_packet_bytes":crate::MAX_PACKET,"max_bundle_bytes":unimatrix_core::MAX_BUNDLE,
            "max_packages":CAPACITY,"operations":["retrieve"],"proof_execution":false,
            "private_tenants":false,"registration_schema":"/registrations/schema","registration_enabled":false
        }))
    }
    pub fn checkpoint(&self, size: u64) -> Result<&[u8], Error> {
        for prefix in [self.target, self.old] {
            if prefix.snapshot().size() == size {
                return Ok(prefix.envelope());
            }
        }
        Err(Error("feed_not_found"))
    }
    fn pinned(&self, id: CheckpointId) -> Result<(), Error> {
        if self.target.checkpoint().id() != id {
            return Err(Error("feed_not_found"));
        }
        Ok(())
    }
    pub fn consistency(&self, old: CheckpointId, target: CheckpointId) -> Result<Vec<u8>, Error> {
        self.pinned(target)?;
        if old != self.old.checkpoint().id() {
            return Err(Error("feed_not_found"));
        }
        encode(json!({"old":old,"target":target,"path":hashes(&self.proof)}))
    }
    fn row(&self, index: u64) -> Result<Value, Error> {
        let log = self.target.snapshot();
        if index >= log.size() {
            return Err(Error("feed_not_found"));
        }
        let leaf = log.entry(index as usize).ok_or(Error("feed_not_found"))?;
        let package = std::str::from_utf8(leaf)
            .map_err(|_| Error("invalid_feed_leaf"))?
            .parse::<PackageId>()?;
        Ok(json!({"index":index,"package":package,"path":hashes(&log.inclusion(index)?)}))
    }
    pub fn inclusion(&self, target: CheckpointId, index: u64) -> Result<Vec<u8>, Error> {
        self.pinned(target)?;
        encode(self.row(index)?)
    }
    pub fn entries(&self, target: CheckpointId, start: u64, count: u64) -> Result<Vec<u8>, Error> {
        self.pinned(target)?;
        let end = start.checked_add(count).ok_or(Error("feed_page_bounds"))?;
        if !(1..=PAGE_LIMIT as u64).contains(&count) || end > self.target.snapshot().size() {
            return Err(Error("feed_page_bounds"));
        }
        let rows = (start..end)
            .map(|i| self.row(i))
            .collect::<Result<Vec<_>, _>>()?;
        encode(json!({"target":target,"entries":rows}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unimatrix_attestation::{checkpoint, feed_wire::Negotiated, public_key};
    use unimatrix_core::log::LogSnapshot;
    fn prefix(count: u8, offset: u8, key: u8) -> CheckedPrefix {
        let mut log = LogSnapshot::new(format!("log:{:064x}", 7).parse().unwrap());
        let ids = (0..count)
            .map(|i| PackageId::of(&[i, offset]).unwrap())
            .collect::<Vec<_>>();
        for id in &ids {
            log = log
                .append(log.root(), log.size(), id.to_string().as_bytes())
                .unwrap();
        }
        let head = log.checkpoint().unwrap();
        let envelope = checkpoint::sign(&head, &[key; 32]).unwrap();
        CheckedPrefix::restore(
            log.log(),
            &public_key(&[key; 32]),
            head.id(),
            &envelope,
            &ids,
        )
        .unwrap()
    }
    #[test]
    fn replay_public_bodies_without_reencoding_checkpoints() {
        let old = prefix(1, 0, 1);
        let next = prefix(18, 0, 1);
        let source = ReadWindow::open(&[b"1"], &old, &next).unwrap();
        let before = old.checkpoint().id();
        let target = next.checkpoint().id();
        let registry = RegistryId::parse(&format!("registry:{:064x}", 4)).unwrap();
        let policy = PolicyId::of(b"policy").unwrap();
        let caps = source.capabilities(&registry, policy).unwrap();
        let receiver = Negotiated::open(&old, &registry, policy, &caps).unwrap();
        let proof = source.consistency(before, target).unwrap();
        let envelope = source.checkpoint(18).unwrap();
        assert_eq!(envelope, next.envelope());
        assert_eq!(source.checkpoint(1).unwrap(), old.envelope());
        assert!(source.checkpoint(2).is_err());
        let first = source.entries(target, 1, 16).unwrap();
        let last = source.entries(target, 17, 1).unwrap();
        let row: Value = serde_json::from_slice(&source.inclusion(target, 17).unwrap()).unwrap();
        assert_eq!(
            row,
            serde_json::from_slice::<Value>(&last).unwrap()["entries"][0]
        );
        let restored = receiver
            .begin(target, envelope, &proof)
            .unwrap()
            .accept(1, 16, &first)
            .unwrap()
            .accept(17, 1, &last)
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(restored.envelope(), envelope);
        assert_eq!(restored.snapshot().root(), next.snapshot().root());
        for (start, count) in [(0, 0), (0, 17), (17, 2), (u64::MAX, 1), (1, u64::MAX)] {
            assert!(source.entries(target, start, count).is_err());
        }
        assert!(source.entries(before, 0, 1).is_err());
        assert!(source.consistency(target, target).is_err());
        assert!(source.inclusion(target, u64::MAX).is_err());
        assert!(source.inclusion(before, 0).is_err());
    }
    #[test]
    fn reject_individually_signed_divergent_views_and_ambiguous_profiles() {
        let old = prefix(1, 0, 1);
        assert!(ReadWindow::open(&[b"1"], &old, &prefix(2, 1, 1)).is_err());
        assert!(ReadWindow::open(&[b"1"], &old, &prefix(1, 1, 1)).is_err());
        assert!(ReadWindow::open(&[b"1"], &old, &prefix(2, 0, 2)).is_err());
        assert!(ReadWindow::open(&[b"1"], &old, &prefix(0, 0, 1)).is_err());
        assert!(ReadWindow::negotiate(&[]).is_err());
        assert!(ReadWindow::negotiate(&[b"1", b"1"]).is_err());
        assert!(ReadWindow::negotiate(&[b"01"]).is_err());
        ReadWindow::negotiate(&[b"1"]).unwrap();
    }
}
