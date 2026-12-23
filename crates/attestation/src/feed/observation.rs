//! Credit one reproduced witness relationship under externally trusted inputs.
//! No time, role assignment, administrative identity or latest policy tip is
//! obtained from a witness claim. Never deserialize this policy from a replica.
use super::CAPACITY;
use crate::{Error, checkpoint, policy::PublicKey, witness};
use unimatrix_core::{
    CheckpointId, PolicyId,
    checkpoint::LogId,
    merkle::{ConsistencyScope, MerkleHash},
};

#[derive(Clone, Copy)]
pub struct Interval {
    pub earliest: u64,
    pub latest: u64,
}

#[derive(Clone, Copy)]
pub enum Withdrawal {
    Clear,
    Effective(u64),
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub key: PublicKey,
    pub operator: [u8; 32],
    pub from: u64,
    pub until: u64,
    pub withdrawal: Withdrawal,
}

/// Role assignments extracted by the host from an independently authenticated
/// policy chain. The host checks signatures and binds each ID to its exact bytes.
pub struct Assignment {
    pub policy: PolicyId,
    pub log: LogId,
    pub signer: Grant,
    pub observer: Grant,
}

pub struct Evidence<'a> {
    pub previous: &'a [u8],
    pub next: &'a [u8],
    pub path: &'a [MerkleHash],
    pub observation: Option<&'a [u8]>,
    /// Other retained envelopes under this same log key. An unauthenticated
    /// entry aborts the comparison. Never treat it as a proven fork.
    pub compared: &'a [&'a [u8]],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Credit {
    Missing,
    Unknown,
    Ineligible,
    Disputed {
        first: CheckpointId,
        second: CheckpointId,
    },
    /// Deduplicate by the complete tuple. Multiple keys under the same
    /// administrative operator cannot supply additional independent credit.
    Eligible {
        operator: [u8; 32],
        previous: CheckpointId,
        next: CheckpointId,
    },
}

enum Window {
    Inside,
    Outside,
    Uncertain,
}
impl Grant {
    fn window(self, t: Interval) -> Window {
        if self.from >= self.until || t.earliest >= self.until || t.latest < self.from {
            return Window::Outside;
        }
        let end = match self.withdrawal {
            Withdrawal::Clear => self.until,
            Withdrawal::Unknown => return Window::Uncertain,
            Withdrawal::Effective(at) => self.until.min(at),
        };
        if t.earliest >= end || end <= self.from {
            Window::Outside
        } else if t.earliest < self.from || t.latest >= end {
            Window::Uncertain
        } else {
            Window::Inside
        }
    }
}

impl Assignment {
    /// Invoke separately for historical and current evaluation. Supply None
    /// for an unavailable authenticated policy tip or uncertain observation time.
    pub fn assess(
        &self,
        pin: CheckpointId,
        tip: Option<PolicyId>,
        time: Option<Interval>,
        e: &Evidence<'_>,
    ) -> Result<Credit, Error> {
        if e.path.len() > 65 || e.compared.len() > CAPACITY as usize {
            return Err(Error("observation_limit"));
        }
        let check = |bytes: &[u8]| {
            let signed = checkpoint::verify(bytes, &self.log, self.signer.key.bytes())?;
            if signed.checkpoint().size() > CAPACITY {
                return Err(Error("feed_capacity"));
            }
            Ok(signed)
        };
        let first = check(e.previous)?;
        let last = check(e.next)?;
        let a = first.checkpoint();
        let b = last.checkpoint();
        if a.id() != pin {
            return Err(Error("witness_previous_mismatch"));
        }
        if a.size() == b.size() && a.root() != b.root() {
            return Ok(Credit::Disputed {
                first: pin,
                second: b.id(),
            });
        }
        for bytes in e.compared {
            let other = check(bytes)?;
            let c = other.checkpoint();
            for selected in [a, b] {
                if selected.size() == c.size() && selected.root() != c.root() {
                    return Ok(Credit::Disputed {
                        first: selected.id(),
                        second: c.id(),
                    });
                }
            }
        }
        let ready = witness::WitnessReady::prepare(&first, &last, pin, e.path)?;
        let Some(envelope) = e.observation else {
            return Ok(Credit::Missing);
        };
        witness::verify(envelope, &ready, self.observer.key.bytes())?;
        if ready.scope() != ConsistencyScope::Extension
            || self.signer.key == self.observer.key
            || self.signer.operator == self.observer.operator
        {
            return Ok(Credit::Ineligible);
        }
        let Some(time) = time else {
            return Ok(Credit::Unknown);
        };
        if time.earliest > time.latest || tip != Some(self.policy) {
            return Ok(Credit::Unknown);
        }
        match (self.signer.window(time), self.observer.window(time)) {
            (Window::Outside, _) | (_, Window::Outside) => Ok(Credit::Ineligible),
            (Window::Uncertain, _) | (_, Window::Uncertain) => Ok(Credit::Unknown),
            _ => Ok(Credit::Eligible {
                operator: self.observer.operator,
                previous: pin,
                next: b.id(),
            }),
        }
    }
}
