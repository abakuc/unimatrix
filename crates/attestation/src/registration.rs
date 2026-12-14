//! Signed discovery proposals. No mathematical or publication authority is produced.
use crate::{Error, policy::PublicKey, publication::RegistryId, sign_payload, verify_payload};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use unimatrix_core::PackageId;

pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_STATE: usize = 4 * 1024 * 1024;
pub const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.registration-request.v1+json";
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error("invalid_registration"))
}
fn text(value: &str, max: usize) -> Result<(), Error> {
    if value.trim().is_empty()
        || value.len() > max
        || value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(Error("invalid_registration_text"));
    }
    Ok(())
}
fn digest(domain: &[u8], bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(bytes);
    format!("{:x}", h.finalize())
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RegistrationId(String);
impl TryFrom<String> for RegistrationId {
    type Error = Error;
    fn try_from(value: String) -> Result<Self, Error> {
        let tail = value
            .strip_prefix("registration:sha256:")
            .ok_or(Error("invalid_registration_id"))?;
        if tail.len() != 64
            || !tail
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_registration_id"));
        }
        Ok(Self(value))
    }
}
impl From<RegistrationId> for String {
    fn from(id: RegistrationId) -> Self {
        id.0
    }
}
impl RegistrationId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionKind {
    NewProof,
    Extension,
    ProjectReference,
    Correction,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMethod {
    Integrity,
    FiniteModel,
    Mathematical,
    Conformance,
    ImplementationProof,
    Integration,
    NotEvaluated,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub kind: SubmissionKind,
    pub name: String,
    pub purpose: String,
    pub package: PackageId,
    pub parent_package: Option<PackageId>,
    pub sources: Vec<String>,
    pub evidence_methods: Vec<EvidenceMethod>,
    pub assumptions: String,
    pub reproduction: String,
    pub licence: String,
    pub attribution: String,
    pub project_references: Vec<String>,
    pub disclosure_authorised: bool,
}
impl Proposal {
    pub fn validate(&self) -> Result<(), Error> {
        if encode(self)?.len() > 16384 {
            return Err(Error("registration_limit"));
        }
        for (s, max) in [
            (&self.name, 160),
            (&self.purpose, 2048),
            (&self.assumptions, 4096),
            (&self.reproduction, 4096),
            (&self.licence, 1024),
            (&self.attribution, 2048),
        ] {
            text(s, max)?;
        }
        if !self.disclosure_authorised {
            return Err(Error("registration_disclosure_required"));
        }
        if spdx::Expression::parse(&self.licence).is_err() {
            return Err(Error("invalid_registration_licence"));
        }
        if self.sources.is_empty() || self.sources.len() > 16 || self.project_references.len() > 16
        {
            return Err(Error("registration_limit"));
        }
        for url in self.sources.iter().chain(&self.project_references) {
            // Reference syntax only: never resolve/fetch URLs or infer disclosure rights.
            text(url, 2048)?;
            if !url.starts_with("https://")
                || url.len() <= 8
                || url.chars().any(char::is_whitespace)
                || url.contains('@')
                || url.contains('\\')
            {
                return Err(Error("invalid_registration_reference"));
            }
        }
        if self.evidence_methods.is_empty()
            || self.evidence_methods.len() > 7
            || self.evidence_methods.iter().collect::<BTreeSet<_>>().len()
                != self.evidence_methods.len()
            || (self
                .evidence_methods
                .contains(&EvidenceMethod::NotEvaluated)
                && self.evidence_methods.len() != 1)
        {
            return Err(Error("invalid_registration_methods"));
        }
        if self.kind == SubmissionKind::Extension && self.parent_package.is_none() {
            return Err(Error("registration_parent_required"));
        }
        if self.kind == SubmissionKind::ProjectReference && self.project_references.is_empty() {
            return Err(Error("registration_run_required"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    NeedsChanges,
    Declined,
    ReadyForCatalogueReview,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Submit {
        proposal: Proposal,
    },
    Query {
        id: RegistrationId,
    },
    Revise {
        id: RegistrationId,
        proposal: Proposal,
    },
    Review {
        id: RegistrationId,
        expected_sequence: usize,
        decision: ReviewDecision,
        note: String,
    },
}
impl Action {
    pub fn route(&self) -> String {
        match self {
            Self::Submit { .. } => "/registrations".into(),
            Self::Query { id } => format!("/registrations/{}/query", id.as_str()),
            Self::Revise { id, .. } => format!("/registrations/{}/revisions", id.as_str()),
            Self::Review { id, .. } => format!("/registrations/{}/reviews", id.as_str()),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub registry: String,
    pub valid_from: u64,
    pub valid_until: u64,
    pub action: Action,
}
impl Request {
    fn validate(&self) -> Result<(), Error> {
        if self.schema != "unimatrix.registration-request.v1"
            || self
                .valid_until
                .checked_sub(self.valid_from)
                .is_none_or(|n| n == 0 || n > 600)
        {
            return Err(Error("invalid_registration_request"));
        }
        RegistryId::parse(&self.registry)?;
        match &self.action {
            Action::Submit { proposal } | Action::Revise { proposal, .. } => proposal.validate()?,
            Action::Review {
                expected_sequence,
                note,
                ..
            } => {
                text(note, 2048)?;
                if *expected_sequence >= 16 {
                    return Err(Error("registration_review_limit"));
                }
            }
            Action::Query { .. } => {}
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub key: String,
    pub envelope: String,
}
impl Packet {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_REQUEST {
            return Err(Error("registration_limit"));
        }
        serde_json::from_slice(bytes).map_err(|_| Error("invalid_registration_request"))
    }
    pub fn sign(request: &Request, seed: &[u8; 32]) -> Result<Self, Error> {
        request.validate()?;
        let envelope = sign_payload(&encode(request)?, PAYLOAD_TYPE, seed)?;
        Ok(Self {
            key: crate::policy::key_text(&crate::public_key(seed)),
            envelope: String::from_utf8(envelope).map_err(|_| Error("invalid_envelope"))?,
        })
    }
    fn checked(&self) -> Result<Request, Error> {
        if encode(self)?.len() > MAX_REQUEST {
            return Err(Error("registration_limit"));
        }
        let key = PublicKey::parse(&self.key)?;
        let payload = verify_payload(self.envelope.as_bytes(), PAYLOAD_TYPE, key.bytes())?;
        let request: Request =
            serde_json::from_slice(&payload).map_err(|_| Error("invalid_registration_request"))?;
        request.validate()?;
        Ok(request)
    }
    fn identity(&self) -> Result<String, Error> {
        Ok(digest(
            b"unimatrix.registration-request.v1\0",
            &encode(&(self.key.as_str(), self.checked()?))?,
        ))
    }
}
#[derive(Debug, Serialize)]
pub struct Policy {
    schema: String,
    registry: String,
    valid_from: u64,
    valid_until: u64,
    submitters: Vec<String>,
    reviewers: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    schema: String,
    registry: String,
    valid_from: u64,
    valid_until: u64,
    submitters: Vec<String>,
    reviewers: Vec<String>,
}
impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 65536 {
            return Err(Error("registration_policy_limit"));
        }
        let d: PolicyDocument =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_registration_policy"))?;
        let p = Self {
            schema: d.schema,
            registry: d.registry,
            valid_from: d.valid_from,
            valid_until: d.valid_until,
            submitters: d.submitters,
            reviewers: d.reviewers,
        };
        RegistryId::parse(&p.registry)?;
        if p.schema != "unimatrix.registration-policy.v1"
            || p.valid_from >= p.valid_until
            || p.submitters.len() > 64
            || p.reviewers.is_empty()
            || p.reviewers.len() > 64
        {
            return Err(Error("invalid_registration_policy"));
        }
        for keys in [&p.submitters, &p.reviewers] {
            if keys.windows(2).any(|w| w[0] >= w[1]) {
                return Err(Error("registration_policy_not_sorted_unique"));
            }
            for key in keys {
                PublicKey::parse(key)?;
            }
        }
        Ok(p)
    }
    pub fn registry(&self) -> &str {
        &self.registry
    }
    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        encode(self)
    }
    fn authorise(&self, packet: &Packet, now: u64) -> Result<Request, Error> {
        let submitter = self.submitters.contains(&packet.key);
        let reviewer = self.reviewers.contains(&packet.key);
        if !submitter && !reviewer {
            return Err(Error("registration_unauthorised"));
        }
        let request = packet.checked()?;
        if request.registry != self.registry
            || now < self.valid_from
            || now >= self.valid_until
            || now < request.valid_from
            || now >= request.valid_until
        {
            return Err(Error("registration_unauthorised"));
        }
        match request.action {
            Action::Submit { .. } | Action::Revise { .. } if !submitter => {
                return Err(Error("registration_unauthorised"));
            }
            Action::Review { .. } if !reviewer => return Err(Error("registration_unauthorised")),
            _ => {}
        }
        Ok(request)
    }
}
// Internal credentials preserve the distinct trust profiles while sharing one reducer.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum Credential {
    Signed(Packet),
    Managed(Box<ManagedPacket>),
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedPacket {
    managed_owner: String,
    request: Request,
}
impl Credential {
    fn is_managed(&self) -> bool {
        matches!(self, Self::Managed(_))
    }
    fn key(&self) -> &str {
        match self {
            Self::Signed(p) => &p.key,
            Self::Managed(p) => &p.managed_owner,
        }
    }
    fn checked(&self) -> Result<Request, Error> {
        match self {
            Self::Signed(p) => p.checked(),
            Self::Managed(p) => {
                managed_identifier(
                    p.managed_owner
                        .strip_prefix("managed-user:")
                        .ok_or(Error("invalid_managed_actor"))?,
                )?;
                p.request.validate()?;
                Ok(p.request.clone())
            }
        }
    }
    fn identity(&self) -> Result<String, Error> {
        match self {
            Self::Signed(p) => p.identity(),
            Self::Managed(_) => Ok(digest(
                b"unimatrix.managed-registration-request.v1\0",
                &encode(&(self.key(), self.checked()?))?,
            )),
        }
    }
}
fn managed_identifier(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || value.len() > 80
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error("invalid_managed_actor"));
    }
    Ok(())
}
fn managed_registry(tenant: &str) -> Result<String, Error> {
    managed_identifier(tenant)?;
    Ok(format!(
        "registry:{}",
        digest(b"unimatrix.managed-tenant.v1\0", tenant.as_bytes())
    ))
}
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRole {
    Member,
    Admin,
    Owner,
}
/// Facts supplied only by a trusted gateway after current identity/membership checks.
/// Deserialising this type does not authenticate a public caller.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActor {
    pub tenant: String,
    pub user: String,
    pub role: ManagedRole,
    pub expires: u64,
}
pub struct ManagedState {
    tenant: String,
    state: State,
}
impl ManagedState {
    pub fn parse(tenant: &str, bytes: &[u8]) -> Result<Self, Error> {
        let registry = managed_registry(tenant)?;
        let state = State::parse_profile(bytes, true)?;
        if state.records.iter().any(|r| {
            r.submission
                .checked()
                .map_or(true, |s| s.registry != registry)
        }) {
            return Err(Error("registration_binding_mismatch"));
        }
        Ok(Self {
            tenant: tenant.into(),
            state,
        })
    }
    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        self.state.canonical()
    }
    pub fn execute(
        &mut self,
        actor: &ManagedActor,
        action: Option<Action>,
        now: u64,
    ) -> Result<Vec<View>, Error> {
        managed_identifier(&actor.user)?;
        if actor.tenant != self.tenant
            || actor
                .expires
                .checked_sub(now)
                .is_none_or(|n| n == 0 || n > 60000)
        {
            return Err(Error("registration_unauthorised"));
        }
        let owner = format!("managed-user:{}", actor.user);
        let reviewer = matches!(actor.role, ManagedRole::Admin | ManagedRole::Owner);
        let Some(action) = action else {
            return self
                .state
                .records
                .iter()
                .enumerate()
                .filter(|(_, r)| reviewer || r.submission.key() == owner)
                .map(|(i, _)| self.state.view(i))
                .collect();
        };
        if matches!(action, Action::Review { .. }) && !reviewer {
            return Err(Error("registration_unauthorised"));
        }
        let registry = managed_registry(&self.tenant)?;
        // These fixed structural bounds are not authentication timestamps. Authority
        // uses the current gateway actor above; records make no signature claim.
        let request = Request {
            schema: "unimatrix.registration-request.v1".into(),
            registry: registry.clone(),
            valid_from: 0,
            valid_until: 600,
            action,
        };
        request.validate()?;
        let route = request.action.route();
        let packet = Credential::Managed(Box::new(ManagedPacket {
            managed_owner: owner.clone(),
            request: request.clone(),
        }));
        let reviewers = if reviewer { vec![owner] } else { vec![] };
        Ok(vec![self.state.apply_authorised(
            request, packet, &registry, &route, &reviewers,
        )?])
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    submission: Credential,
    reviews: Vec<Credential>,
}
#[derive(Default, Serialize)]
pub struct State {
    records: Vec<Record>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationStatus {
    Pending,
    NeedsChanges,
    Declined,
    ReadyForCatalogueReview,
    Superseded,
}
#[derive(Serialize)]
pub struct View {
    pub schema: &'static str,
    pub id: RegistrationId,
    pub submitter: String,
    pub proposal: Proposal,
    pub predecessor: Option<RegistrationId>,
    pub successor: Option<RegistrationId>,
    pub status: RegistrationStatus,
    pub review_sequence: usize,
    pub reviews: Vec<ReviewView>,
    pub mathematical: &'static str,
    pub publication: &'static str,
}
#[derive(Serialize)]
pub struct ReviewView {
    pub reviewer: String,
    pub decision: ReviewDecision,
    pub note: String,
    pub request_id: String,
}
fn submitted(record: &Record) -> Result<(RegistrationId, Option<RegistrationId>, Proposal), Error> {
    let request = record.submission.checked()?;
    let (parent, proposal) = match request.action {
        Action::Submit { proposal } => (None, proposal),
        Action::Revise { id, proposal } => (Some(id), proposal),
        _ => return Err(Error("invalid_registration_state")),
    };
    let bytes = encode(&(
        request.registry,
        record.submission.key(),
        &parent,
        &proposal,
    ))?;
    let id = RegistrationId(format!(
        "registration:sha256:{}",
        digest(b"unimatrix.registration.v1\0", &bytes)
    ));
    Ok((id, parent, proposal))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateDocument {
    records: Vec<Record>,
}
impl State {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse_profile(bytes, false)
    }
    fn parse_profile(bytes: &[u8], managed: bool) -> Result<Self, Error> {
        if bytes.len() > MAX_STATE {
            return Err(Error("registration_quota"));
        }
        let document: StateDocument =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_registration_state"))?;
        let state = Self {
            records: document.records,
        };
        if state.records.len() > 128 {
            return Err(Error("registration_quota"));
        }
        let mut ids = BTreeSet::new();
        let mut parents = BTreeSet::new();
        for record in &state.records {
            if record.submission.is_managed() != managed
                || record.reviews.iter().any(|p| p.is_managed() != managed)
            {
                return Err(Error("registration_profile_mismatch"));
            }
            let (id, parent, _) = submitted(record)?;
            if !ids.insert(id.clone()) || record.reviews.len() > 16 {
                return Err(Error("invalid_registration_state"));
            }
            if let Some(parent) = parent {
                let owner = state
                    .records
                    .iter()
                    .find(|r| submitted(r).is_ok_and(|s| s.0 == parent))
                    .ok_or(Error("invalid_registration_state"))?;
                if !ids.contains(&parent)
                    || parent == id
                    || !parents.insert(parent)
                    || owner.submission.key() != record.submission.key()
                {
                    return Err(Error("invalid_registration_state"));
                }
            }
            for (i, packet) in record.reviews.iter().enumerate() {
                let request = packet.checked()?;
                if request.registry != record.submission.checked()?.registry {
                    return Err(Error("invalid_registration_state"));
                }
                match request.action {
                    Action::Review {
                        id: subject,
                        expected_sequence,
                        ..
                    } if subject == id
                        && expected_sequence == i
                        && packet.key() != record.submission.key() => {}
                    _ => return Err(Error("invalid_registration_state")),
                }
            }
        }
        Ok(state)
    }
    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        let bytes = encode(self)?;
        if bytes.len() > MAX_STATE {
            return Err(Error("registration_quota"));
        }
        Ok(bytes)
    }
    fn successor(&self, id: &RegistrationId) -> Result<Option<RegistrationId>, Error> {
        for record in &self.records {
            let (child, parent, _) = submitted(record)?;
            if parent.as_ref() == Some(id) {
                return Ok(Some(child));
            }
        }
        Ok(None)
    }
    fn view(&self, index: usize) -> Result<View, Error> {
        let record = &self.records[index];
        let (id, predecessor, proposal) = submitted(record)?;
        let successor = self.successor(&id)?;
        let mut reviews = vec![];
        let mut status = RegistrationStatus::Pending;
        for packet in &record.reviews {
            if let Action::Review { decision, note, .. } = packet.checked()?.action {
                status = match decision {
                    ReviewDecision::NeedsChanges => RegistrationStatus::NeedsChanges,
                    ReviewDecision::Declined => RegistrationStatus::Declined,
                    ReviewDecision::ReadyForCatalogueReview => {
                        RegistrationStatus::ReadyForCatalogueReview
                    }
                };
                reviews.push(ReviewView {
                    reviewer: packet.key().to_string(),
                    decision,
                    note,
                    request_id: packet.identity()?,
                });
            }
        }
        if successor.is_some() {
            status = RegistrationStatus::Superseded;
        }
        Ok(View {
            schema: "unimatrix.registration-view.v1",
            id,
            submitter: record.submission.key().to_string(),
            proposal,
            predecessor,
            successor,
            status,
            review_sequence: reviews.len(),
            reviews,
            mathematical: "not_evaluated",
            publication: "not_performed",
        })
    }
    /// All current authority is recomputed. Neither remote nor persisted review status grants authority.
    pub fn apply(
        &mut self,
        policy: &Policy,
        packet: Packet,
        route: &str,
        now: u64,
    ) -> Result<View, Error> {
        let request = policy.authorise(&packet, now)?;
        self.apply_authorised(
            request,
            Credential::Signed(packet),
            policy.registry(),
            route,
            &policy.reviewers,
        )
    }
    fn apply_authorised(
        &mut self,
        request: Request,
        packet: Credential,
        registry: &str,
        route: &str,
        reviewers: &[String],
    ) -> Result<View, Error> {
        for record in &self.records {
            if record.submission.checked()?.registry != registry {
                return Err(Error("invalid_registration_state"));
            }
        }
        if request.action.route() != route {
            return Err(Error("registration_binding_mismatch"));
        }
        match &request.action {
            Action::Submit { .. } | Action::Revise { .. } => {
                let record = Record {
                    submission: packet.clone(),
                    reviews: vec![],
                };
                let (id, parent, _) = submitted(&record)?;
                if let Some(index) = self
                    .records
                    .iter()
                    .position(|r| submitted(r).is_ok_and(|s| s.0 == id))
                {
                    return self.view(index);
                }
                if let Some(parent) = parent {
                    let original = self
                        .records
                        .iter()
                        .find(|r| submitted(r).is_ok_and(|s| s.0 == parent))
                        .ok_or(Error("registration_unauthorised"))?;
                    if original.submission.key() != packet.key() {
                        return Err(Error("registration_unauthorised"));
                    }
                    if self.successor(&parent)?.is_some() {
                        return Err(Error("registration_conflict"));
                    }
                }
                if self.records.len() >= 128 {
                    return Err(Error("registration_quota"));
                }
                self.records.push(record);
                if let Err(e) = self.canonical() {
                    self.records.pop();
                    return Err(e);
                }
                self.view(self.records.len() - 1)
            }
            Action::Query { id } | Action::Review { id, .. } => {
                let index = self
                    .records
                    .iter()
                    .position(|r| submitted(r).is_ok_and(|s| &s.0 == id))
                    .ok_or(Error("registration_unauthorised"))?;
                let record = &self.records[index];
                if packet.key() != record.submission.key()
                    && !reviewers.iter().any(|key| key == packet.key())
                {
                    return Err(Error("registration_unauthorised"));
                }
                if let Action::Review {
                    expected_sequence, ..
                } = &request.action
                {
                    if packet.key() == record.submission.key() {
                        return Err(Error("registration_unauthorised"));
                    }
                    let identity = packet.identity()?;
                    if record
                        .reviews
                        .iter()
                        .any(|r| r.identity().is_ok_and(|s| s == identity))
                    {
                        return self.view(index);
                    }
                    if *expected_sequence != record.reviews.len() || self.successor(id)?.is_some() {
                        return Err(Error("registration_conflict"));
                    }
                    if record.reviews.len() >= 16 {
                        return Err(Error("registration_review_limit"));
                    }
                    self.records[index].reviews.push(packet);
                    if let Err(e) = self.canonical() {
                        self.records[index].reviews.pop();
                        return Err(e);
                    }
                }
                self.view(index)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        let mut submitters = vec![
            crate::policy::key_text(&crate::public_key(&[1; 32])),
            crate::policy::key_text(&crate::public_key(&[2; 32])),
        ];
        submitters.sort();
        Policy::parse(&serde_json::to_vec(&serde_json::json!({"schema":"unimatrix.registration-policy.v1","registry":format!("registry:{:064x}",1),"valid_from":0,"valid_until":1000,"submitters":submitters,"reviewers":[crate::policy::key_text(&crate::public_key(&[3;32]))]})).unwrap()).unwrap()
    }
    fn proposal() -> Proposal {
        Proposal {
            kind: SubmissionKind::NewProof,
            name: "Registration admission".into(),
            purpose: "A finite model, not application correctness".into(),
            package: PackageId::of(b"fixture").unwrap(),
            parent_package: None,
            sources: vec!["https://example.org/model".into()],
            evidence_methods: vec![EvidenceMethod::FiniteModel],
            assumptions: "Authentication is an adapter assumption".into(),
            reproduction: "Run pinned Bend gate".into(),
            licence: "MIT".into(),
            attribution: "Abakuc".into(),
            project_references: vec![],
            disclosure_authorised: true,
        }
    }
    fn packet(action: Action, seed: u8) -> Packet {
        Packet::sign(
            &Request {
                schema: "unimatrix.registration-request.v1".into(),
                registry: policy().registry,
                valid_from: 10,
                valid_until: 100,
                action,
            },
            &[seed; 32],
        )
        .unwrap()
    }
    fn run(state: &mut State, packet: Packet) -> Result<View, Error> {
        let route = packet.checked()?.action.route();
        state.apply(&policy(), packet, &route, 20)
    }
    #[test]
    fn managed_gateway_reuses_lifecycle_without_claiming_user_signatures() {
        let mut state = ManagedState::parse("tenant-a", br#"{"records":[]}"#).unwrap();
        let mut actor = ManagedActor {
            tenant: "tenant-a".into(),
            user: "alice".into(),
            role: ManagedRole::Member,
            expires: 100,
        };
        let first = state
            .execute(
                &actor,
                Some(Action::Submit {
                    proposal: proposal(),
                }),
                20,
            )
            .unwrap()
            .remove(0);
        assert_eq!(first.submitter, "managed-user:alice");
        assert_eq!(first.mathematical, "not_evaluated");
        assert!(State::parse(&state.canonical().unwrap()).is_err());
        assert!(ManagedState::parse("tenant-b", &state.canonical().unwrap()).is_err());
        actor.user = "bob".into();
        assert!(state.execute(&actor, None, 20).unwrap().is_empty());
        assert!(
            state
                .execute(
                    &actor,
                    Some(Action::Query {
                        id: first.id.clone()
                    }),
                    20
                )
                .is_err()
        );
        let review = Action::Review {
            id: first.id.clone(),
            expected_sequence: 0,
            decision: ReviewDecision::ReadyForCatalogueReview,
            note: "Exact workspace review, not publication".into(),
        };
        assert!(state.execute(&actor, Some(review.clone()), 20).is_err());
        actor.role = ManagedRole::Admin;
        assert_eq!(
            state.execute(&actor, Some(review.clone()), 20).unwrap()[0].review_sequence,
            1
        );
        assert_eq!(
            state.execute(&actor, Some(review), 20).unwrap()[0].review_sequence,
            1
        );
        actor.user = "alice".into();
        assert!(
            state
                .execute(
                    &actor,
                    Some(Action::Review {
                        id: first.id.clone(),
                        expected_sequence: 1,
                        decision: ReviewDecision::Declined,
                        note: "self review".into()
                    }),
                    20
                )
                .is_err()
        );
        let next = state
            .execute(
                &actor,
                Some(Action::Revise {
                    id: first.id,
                    proposal: proposal(),
                }),
                20,
            )
            .unwrap()
            .remove(0);
        assert_eq!(next.status, RegistrationStatus::Pending);
        assert_eq!(next.review_sequence, 0);
        let mut restored = ManagedState::parse("tenant-a", &state.canonical().unwrap()).unwrap();
        assert_eq!(restored.execute(&actor, None, 20).unwrap().len(), 2);
        assert!(restored.execute(&actor, None, 100).is_err());
        let mut signed = State::default();
        run(
            &mut signed,
            packet(
                Action::Submit {
                    proposal: proposal(),
                },
                1,
            ),
        )
        .unwrap();
        assert!(ManagedState::parse("tenant-a", &signed.canonical().unwrap()).is_err());
    }
    #[test]
    fn lifecycle_private_retry_revision_and_review_binding() {
        let mut state = State::default();
        let submit = packet(
            Action::Submit {
                proposal: proposal(),
            },
            1,
        );
        let first = run(&mut state, submit.clone()).unwrap();
        let bytes = state.canonical().unwrap();
        assert_eq!(first.status, RegistrationStatus::Pending);
        assert_eq!(first.publication, "not_performed");
        assert_eq!(first.mathematical, "not_evaluated");
        assert_eq!(run(&mut state, submit).unwrap().id, first.id);
        assert_eq!(state.canonical().unwrap(), bytes);
        assert!(
            run(
                &mut state,
                packet(
                    Action::Query {
                        id: first.id.clone()
                    },
                    2
                )
            )
            .is_err()
        );
        let review = packet(
            Action::Review {
                id: first.id.clone(),
                expected_sequence: 0,
                decision: ReviewDecision::ReadyForCatalogueReview,
                note: "Exact model references checked; not publication approval".into(),
            },
            3,
        );
        assert_eq!(run(&mut state, review.clone()).unwrap().review_sequence, 1);
        assert_eq!(run(&mut state, review).unwrap().review_sequence, 1);
        assert!(
            run(
                &mut state,
                packet(
                    Action::Review {
                        id: first.id.clone(),
                        expected_sequence: 0,
                        decision: ReviewDecision::Declined,
                        note: "Competing review".into()
                    },
                    3
                )
            )
            .is_err()
        );
        let mut changed = proposal();
        changed.name = "Corrected model".into();
        let revise = packet(
            Action::Revise {
                id: first.id.clone(),
                proposal: changed,
            },
            1,
        );
        let second = run(&mut state, revise.clone()).unwrap();
        assert_ne!(first.id, second.id);
        assert_eq!(second.status, RegistrationStatus::Pending);
        assert_eq!(second.review_sequence, 0);
        assert_eq!(run(&mut state, revise).unwrap().id, second.id);
        assert_eq!(
            run(
                &mut state,
                packet(
                    Action::Query {
                        id: first.id.clone()
                    },
                    1
                )
            )
            .unwrap()
            .status,
            RegistrationStatus::Superseded
        );
        assert!(
            run(
                &mut state,
                packet(
                    Action::Review {
                        id: first.id,
                        expected_sequence: 1,
                        decision: ReviewDecision::Declined,
                        note: "stale predecessor".into()
                    },
                    3
                )
            )
            .is_err()
        );
        let mut restored = State::parse(&state.canonical().unwrap()).unwrap();
        assert_eq!(
            run(&mut restored, packet(Action::Query { id: second.id }, 1))
                .unwrap()
                .status,
            RegistrationStatus::Pending
        );
    }
    #[test]
    fn authority_expiry_routes_and_revocation_fail_closed() {
        let mut state = State::default();
        let submit = packet(
            Action::Submit {
                proposal: proposal(),
            },
            1,
        );
        assert!(
            state
                .apply(&policy(), submit.clone(), "/packages", 20)
                .is_err()
        );
        assert!(
            state
                .apply(&policy(), submit.clone(), "/registrations", 100)
                .is_err()
        );
        assert!(
            state
                .apply(&policy(), submit.clone(), "/registrations", 9)
                .is_err()
        );
        let first = run(&mut state, submit.clone()).unwrap();
        let mut revoked = policy();
        revoked.submitters.clear();
        assert!(state.apply(&revoked, submit, "/registrations", 20).is_err());
        assert!(
            run(
                &mut state,
                packet(
                    Action::Review {
                        id: first.id.clone(),
                        expected_sequence: 0,
                        decision: ReviewDecision::Declined,
                        note: "forged role".into()
                    },
                    1
                )
            )
            .is_err()
        );
        let mut both = policy();
        both.reviewers
            .push(crate::policy::key_text(&crate::public_key(&[1; 32])));
        both.reviewers.sort();
        let self_review = packet(
            Action::Review {
                id: first.id,
                expected_sequence: 0,
                decision: ReviewDecision::Declined,
                note: "self review".into(),
            },
            1,
        );
        let route = self_review.checked().unwrap().action.route();
        assert!(state.apply(&both, self_review, &route, 20).is_err());
        let mut wrong = packet(
            Action::Submit {
                proposal: proposal(),
            },
            1,
        );
        wrong.key = crate::policy::key_text(&crate::public_key(&[2; 32]));
        assert!(run(&mut state, wrong).is_err());
    }
    #[test]
    fn quotas_refuse_without_changing_committed_state() {
        let mut state = State::default();
        for i in 0..128 {
            let mut p = proposal();
            p.name = format!("proposal-{i}");
            run(&mut state, packet(Action::Submit { proposal: p }, 1)).unwrap();
        }
        let before = state.canonical().unwrap();
        let mut p = proposal();
        p.name = "over quota".into();
        assert_eq!(
            run(&mut state, packet(Action::Submit { proposal: p }, 1))
                .err()
                .unwrap()
                .code(),
            "registration_quota"
        );
        assert_eq!(before, state.canonical().unwrap());
    }
    #[test]
    fn malformed_persisted_state_and_claims_are_not_trusted() {
        assert!(Packet::parse(br#"{"key":"a","key":"b","envelope":"x"}"#).is_err());
        assert!(Packet::parse(&vec![b' '; MAX_REQUEST + 1]).is_err());
        let mut p = proposal();
        p.disclosure_authorised = false;
        assert!(p.validate().is_err());
        p = proposal();
        p.evidence_methods.push(EvidenceMethod::NotEvaluated);
        assert!(p.validate().is_err());
        p = proposal();
        p.kind = SubmissionKind::Extension;
        assert!(p.validate().is_err());
        p = proposal();
        p.kind = SubmissionKind::ProjectReference;
        assert!(p.validate().is_err());
        let mut state = State::default();
        run(
            &mut state,
            packet(
                Action::Submit {
                    proposal: proposal(),
                },
                1,
            ),
        )
        .unwrap();
        let bytes = state.canonical().unwrap();
        let mut doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        doc["records"][0]["published"] = serde_json::Value::Bool(true);
        assert!(State::parse(&serde_json::to_vec(&doc).unwrap()).is_err());
        doc = serde_json::from_slice(&bytes).unwrap();
        let first = doc["records"][0].clone();
        doc["records"].as_array_mut().unwrap().push(first);
        assert!(State::parse(&serde_json::to_vec(&doc).unwrap()).is_err());
    }
}
