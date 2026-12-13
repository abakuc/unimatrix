//! Deterministic operational journal. Recorded results are claims, not verified proofs.
use crate::{Error, EvidenceId, ExpectedCheckInputs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub const MAX_JOB: usize = 65536;
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LeaseToken([u8; 32]);
impl LeaseToken {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Error> {
        if bytes == [0; 32] {
            return Err(Error("invalid_lease_token"));
        }
        Ok(Self(bytes))
    }
}
impl std::fmt::Debug for LeaseToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeaseToken(REDACTED)")
    }
}
impl From<LeaseToken> for String {
    fn from(t: LeaseToken) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        for b in t.0 {
            let _ = write!(text, "{b:02x}");
        }
        text
    }
}
impl TryFrom<String> for LeaseToken {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_lease_token"));
        }
        let mut bytes = [0; 32];
        for (slot, pair) in bytes.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
            let n = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            *slot = n(pair[0]) * 16 + n(pair[1]);
        }
        Self::from_bytes(bytes)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestDocument {
    expected: ExpectedCheckInputs,
    lease_seconds: u64,
    max_attempts: u8,
    nonce: String,
    profile: String,
    schema: String,
}
#[derive(Clone)]
pub struct JobRequest {
    document: RequestDocument,
    canonical: Vec<u8>,
    id: EvidenceId,
}
impl JobRequest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_JOB {
            return Err(Error("job_limit"));
        }
        let document: RequestDocument =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_job_request"))?;
        if document.schema != "unimatrix.verification-job.v1"
            || document.profile != "native_lean_export_v1"
        {
            return Err(Error("unsupported_job_profile"));
        }
        if !(180..=600).contains(&document.lease_seconds)
            || !(1..=3).contains(&document.max_attempts)
            || document.nonce.len() != 32
            || !document
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_job_request"));
        }
        let canonical = serde_json::to_vec(&document).map_err(|_| Error("invalid_job_request"))?;
        let id = EvidenceId::of(&canonical)?;
        Ok(Self {
            document,
            canonical,
            id,
        })
    }
    pub fn id(&self) -> EvidenceId {
        self.id
    }
    pub fn expected(&self) -> ExpectedCheckInputs {
        self.document.expected
    }
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Claim {
        at: u64,
        token: LeaseToken,
    },
    Record {
        at: u64,
        token: LeaseToken,
        attempt: u8,
        report: EvidenceId,
    },
    Cancel {
        at: u64,
    },
}
impl Event {
    fn at(&self) -> u64 {
        match *self {
            Self::Claim { at, .. } | Self::Record { at, .. } | Self::Cancel { at } => at,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum State {
    Queued,
    Leased {
        attempt: u8,
        token: LeaseToken,
        until: u64,
    },
    Recorded {
        attempt: u8,
        report: EvidenceId,
    },
    Cancelled,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalDocument {
    events: Vec<Event>,
    request: RequestDocument,
    schema: String,
}
/// Reconstructed operational state; no mathematical qualification can be obtained here.
pub struct Journal {
    request: JobRequest,
    events: Vec<Event>,
    state: State,
}
impl Journal {
    pub fn new(request: JobRequest) -> Self {
        Self {
            request,
            events: Vec::new(),
            state: State::Queued,
        }
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_JOB {
            return Err(Error("job_limit"));
        }
        let d: JournalDocument =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_job_journal"))?;
        if d.schema != "unimatrix.job-journal.v1" || d.events.len() > 8 {
            return Err(Error("invalid_job_journal"));
        }
        let request = JobRequest::from_json(
            &serde_json::to_vec(&d.request).map_err(|_| Error("invalid_job_request"))?,
        )?;
        Self::replay(request, d.events)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&JournalDocument {
            events: self.events.clone(),
            request: self.request.document.clone(),
            schema: "unimatrix.job-journal.v1".into(),
        })
        .map_err(|_| Error("invalid_job_journal"))
    }
    pub fn request(&self) -> &JobRequest {
        &self.request
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn extends_one(&self, previous: &Self) -> bool {
        self.request.canonical() == previous.request.canonical()
            && self.events.len() == previous.events.len() + 1
            && self.events.starts_with(&previous.events)
    }
    pub fn append(&self, event: Event) -> Result<Self, Error> {
        let mut events = self.events.clone();
        events.push(event);
        Self::replay(self.request.clone(), events)
    }
    fn replay(request: JobRequest, events: Vec<Event>) -> Result<Self, Error> {
        if events.len() > 8 {
            return Err(Error("job_event_limit"));
        }
        let mut state = State::Queued;
        let mut last = 0;
        let mut count = 0u8;
        let mut tokens = BTreeSet::new();
        for event in &events {
            let at = event.at();
            if at < last {
                return Err(Error("job_clock_regression"));
            }
            last = at;
            match *event {
                Event::Claim { token, .. } => {
                    match state {
                        State::Queued => (),
                        State::Leased { until, .. } if at >= until => (),
                        _ => return Err(Error("job_not_claimable")),
                    };
                    if count >= request.document.max_attempts {
                        return Err(Error("job_attempt_limit"));
                    }
                    if !tokens.insert(token) {
                        return Err(Error("reused_lease_token"));
                    }
                    count = count.checked_add(1).ok_or(Error("job_attempt_limit"))?;
                    let until = at
                        .checked_add(request.document.lease_seconds)
                        .ok_or(Error("job_time_overflow"))?;
                    state = State::Leased {
                        attempt: count,
                        token,
                        until,
                    };
                }
                Event::Record {
                    token,
                    attempt,
                    report,
                    ..
                } => {
                    match state {
                        State::Leased {
                            attempt: active,
                            token: owner,
                            until,
                        } if active == attempt && owner == token && at < until => (),
                        _ => return Err(Error("stale_job_completion")),
                    };
                    state = State::Recorded { attempt, report };
                }
                Event::Cancel { .. } => {
                    if matches!(state, State::Recorded { .. } | State::Cancelled) {
                        return Err(Error("job_terminal"));
                    }
                    state = State::Cancelled;
                }
            }
        }
        Ok(Self {
            request,
            events,
            state,
        })
    }
}
