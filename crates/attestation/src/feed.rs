//! Cryptographic prefix checking for the bounded package feed.
//! A checked prefix is neither a durable cursor nor evidence of publication rights.
//! The host pins the scope, log and signer, retains original bytes and paths,
//! and handles policy, package availability, persistence and conflicting views.
use crate::{
    Error,
    checkpoint::{self, SignatureCheckedCheckpoint},
    publication::{PublicationPolicy, PublicationReady, RegistryId},
    witness::WitnessReady,
};
use unimatrix_core::{
    CheckpointId, PackageId,
    checkpoint::{Checkpoint, LogId},
    log::LogSnapshot,
    merkle::{ConsistencyScope, MerkleHash, verify_inclusion},
};

pub mod history;
pub mod observation;

pub const CAPACITY: u64 = 128;
pub const PAGE_LIMIT: usize = 16;

#[derive(Debug)]
pub struct CheckedPrefix {
    log: LogSnapshot,
    signed: SignatureCheckedCheckpoint,
    envelope: Vec<u8>,
}

fn append(log: &LogSnapshot, package: PackageId) -> Result<LogSnapshot, Error> {
    let leaf = package.to_string();
    if (0..log.size()).any(|i| log.entry(i as usize) == Some(leaf.as_bytes())) {
        return Err(Error("duplicate_feed_package"));
    }
    if log.size() >= CAPACITY {
        return Err(Error("feed_capacity"));
    }
    log.append(log.root(), log.size(), leaf.as_bytes())
        .map_err(|e| Error(e.code()))
}

impl CheckedPrefix {
    /// Reconstruct from an ordered list of typed IDs and an independently
    /// retained checkpoint ID. Never take the pin from the incoming envelope.
    pub fn restore(
        log: &LogId,
        key: &[u8; 32],
        pin: CheckpointId,
        envelope: &[u8],
        packages: &[PackageId],
    ) -> Result<Self, Error> {
        if packages.len() > CAPACITY as usize {
            return Err(Error("feed_capacity"));
        }
        let signed = checkpoint::verify(envelope, log, key)?;
        let target = signed.checkpoint();
        if target.id() != pin || target.size() != packages.len() as u64 {
            return Err(Error("feed_anchor_mismatch"));
        }
        let mut snapshot = LogSnapshot::new(log.clone());
        for package in packages {
            snapshot = append(&snapshot, *package)?;
        }
        if snapshot.root() != target.root() {
            return Err(Error("feed_root_mismatch"));
        }
        Ok(Self {
            log: snapshot,
            signed,
            envelope: envelope.to_vec(),
        })
    }

    pub fn snapshot(&self) -> &LogSnapshot {
        &self.log
    }

    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    pub fn checkpoint(&self) -> &Checkpoint {
        self.signed.checkpoint()
    }

    /// Same pinned signer only. A rotated key requires a separate policy decision.
    /// On signed conflict the host must retain both envelopes and freeze progress.
    pub fn stage(&self, envelope: &[u8], path: &[MerkleHash]) -> Result<StagedPrefix, Error> {
        let signed = checkpoint::verify(envelope, self.log.log(), self.signed.public_key())?;
        let size = signed.checkpoint().size();
        if size > CAPACITY {
            return Err(Error("feed_capacity"));
        }
        if size < self.log.size() {
            return Err(Error("feed_rollback"));
        }
        let relationship =
            WitnessReady::prepare(&self.signed, &signed, self.checkpoint().id(), path)?;
        // Reuse the canonical snapshot. Never expose a partially verified log.
        let bytes = self.log.encode().map_err(|e| Error(e.code()))?;
        let log = LogSnapshot::decode(&bytes).map_err(|e| Error(e.code()))?;
        let original = if size == log.size() {
            self.envelope()
        } else {
            envelope
        };
        Ok(StagedPrefix {
            log,
            signed,
            envelope: original.to_vec(),
            scope: relationship.scope(),
        })
    }
}

pub struct Entry<'a> {
    pub index: u64,
    pub package: PackageId,
    pub path: &'a [MerkleHash],
}

#[derive(Debug)]
pub struct StagedPrefix {
    log: LogSnapshot,
    signed: SignatureCheckedCheckpoint,
    envelope: Vec<u8>,
    scope: ConsistencyScope,
}

impl StagedPrefix {
    pub(crate) fn target_id(&self) -> CheckpointId {
        self.signed.checkpoint().id()
    }
    pub fn scope(&self) -> ConsistencyScope {
        self.scope
    }

    pub fn next_index(&self) -> u64 {
        self.log.size()
    }

    /// Consuming self discards the whole staging attempt on a rejected page.
    /// The caller's trusted prefix is never mutated.
    pub fn page(mut self, target: CheckpointId, entries: &[Entry<'_>]) -> Result<Self, Error> {
        let head = self.signed.checkpoint();
        if target != head.id() {
            return Err(Error("feed_target_mismatch"));
        }
        if entries.is_empty() || entries.len() > PAGE_LIMIT {
            return Err(Error("feed_page_size"));
        }
        for entry in entries {
            if entry.index != self.log.size() || entry.index >= head.size() {
                return Err(Error("feed_position_mismatch"));
            }
            let leaf = MerkleHash::leaf(entry.package.to_string().as_bytes())
                .map_err(|e| Error(e.code()))?;
            verify_inclusion(leaf, entry.index, head.size(), head.root(), entry.path)
                .map_err(|e| Error(e.code()))?;
            self.log = append(&self.log, entry.package)?;
        }
        Ok(self)
    }

    pub fn finish(self) -> Result<CheckedPrefix, Error> {
        let target = self.signed.checkpoint();
        if self.log.size() != target.size() {
            return Err(Error("feed_incomplete"));
        }
        if self.log.root() != target.root() {
            return Err(Error("feed_root_mismatch"));
        }
        Ok(CheckedPrefix {
            log: self.log,
            signed: self.signed,
            envelope: self.envelope,
        })
    }
}

/// One independently configured public destination. The host must enforce a
/// one-to-one assignment, including the distribution boundary and issuer scope.
pub struct Destination<'a> {
    pub log: &'a LogId,
    pub signer: &'a [u8; 32],
    pub registry: &'a RegistryId,
    pub policy: &'a PublicationPolicy,
}

/// No branch constitutes publication success. The host must compare exact
/// packet bytes on retry and serialize reservations against the indicated parent.
#[derive(Debug)]
pub enum Proposal {
    CompareOriginal {
        index: u64,
    },
    Reserve {
        parent: CheckpointId,
        index: u64,
        next: LogSnapshot,
    },
}

impl Destination<'_> {
    /// Prepare one change against the latest visible state. Run only while
    /// the host holds its admission lock, after re-authorising the packet.
    /// Recheck the policy, clock and parent after every async boundary.
    pub fn propose(
        &self,
        prefix: &CheckedPrefix,
        expected: CheckpointId,
        publication: &PublicationReady<'_>,
        now: u64,
    ) -> Result<Proposal, Error> {
        if self.log != prefix.snapshot().log()
            || self.signer != prefix.signed.public_key()
            || self.registry != self.policy.registry()
            || publication.policy() != self.policy.id()
        {
            return Err(Error("feed_destination_mismatch"));
        }
        if publication.evaluated_at() != now {
            return Err(Error("feed_admission_stale"));
        }
        let package = publication.bundle().id();
        let log = prefix.snapshot();
        let leaf = package.to_string();
        // A lost response may be retried with an old parent. The position
        // identifies the record to compare, never a replacement operation.
        if let Some(index) =
            (0..log.size()).find(|&i| log.entry(i as usize) == Some(leaf.as_bytes()))
        {
            return Ok(Proposal::CompareOriginal { index });
        }
        if expected != prefix.checkpoint().id() {
            return Err(Error("feed_parent_changed"));
        }
        Ok(Proposal::Reserve {
            parent: expected,
            index: log.size(),
            next: append(log, package)?,
        })
    }
}
