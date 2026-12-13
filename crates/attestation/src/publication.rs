//! Explicit publisher authority under an operator-selected policy; never mathematical truth.
use crate::{Error, policy::PublicKey, sign_payload, verify_payload};
use serde::{Deserialize, Serialize};
use unimatrix_core::{
    EvidenceId, IntegrityChecked, Kind, Manifest, PackageId, PolicyId, disclosure,
};
pub const MAX_POLICY: usize = 64 * 1024;
pub const MAX_INTENT: usize = 64 * 1024;
pub const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.publication-intent.v1+json";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryId(String);
impl RegistryId {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let id = text
            .strip_prefix("registry:")
            .ok_or(Error("invalid_registry_identity"))?;
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_registry_identity"));
        }
        Ok(Self(text.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum KeyStatus {
    Active,
    Revoked { effective_at: u64 },
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    key: String,
    state: KeyStatus,
    valid_from: u64,
    valid_until: u64,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    licences: Vec<String>,
    publishers: Vec<Grant>,
    registry: String,
    schema: String,
    valid_from: u64,
    valid_until: u64,
}
#[derive(Debug)]
pub struct PublicationPolicy {
    document: PolicyDocument,
    canonical: Vec<u8>,
    id: PolicyId,
    registry: RegistryId,
}
impl PublicationPolicy {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_POLICY {
            return Err(Error("publication_policy_limit"));
        }
        let document: PolicyDocument =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_publication_policy"))?;
        if document.schema != "unimatrix.publication-policy.v1" {
            return Err(Error("unsupported_publication_policy"));
        }
        let registry = RegistryId::parse(&document.registry)?;
        if document.valid_from >= document.valid_until
            || document.publishers.is_empty()
            || document.publishers.len() > 64
            || document.licences.is_empty()
            || document.licences.len() > 64
        {
            return Err(Error("invalid_publication_policy"));
        }
        if document.publishers.windows(2).any(|p| p[0].key >= p[1].key)
            || document.licences.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(Error("publication_policy_not_unique_sorted"));
        }
        for grant in &document.publishers {
            PublicKey::parse(&grant.key)?;
            if grant.valid_from >= grant.valid_until {
                return Err(Error("invalid_publisher_window"));
            }
        }
        for licence in &document.licences {
            if licence.len() > 4096 || spdx::Expression::parse(licence).is_err() {
                return Err(Error("unsupported_licence_expression"));
            }
        }
        let canonical =
            serde_json::to_vec(&document).map_err(|_| Error("invalid_publication_policy"))?;
        let id = PolicyId::of(&canonical).map_err(|e| Error(e.code()))?;
        Ok(Self {
            document,
            canonical,
            id,
            registry,
        })
    }
    pub fn id(&self) -> PolicyId {
        self.id
    }
    pub fn registry(&self) -> &RegistryId {
        &self.registry
    }
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
    fn publisher(&self, key: &PublicKey, now: u64) -> Result<(), Error> {
        if now < self.document.valid_from || now >= self.document.valid_until {
            return Err(Error("publication_policy_outside_window"));
        }
        let text = crate::policy::key_text(key.bytes());
        let grant = self
            .document
            .publishers
            .iter()
            .find(|g| g.key == text)
            .ok_or(Error("unauthorised_publisher"))?;
        if now < grant.valid_from || now >= grant.valid_until {
            return Err(Error("publisher_outside_window"));
        }
        if matches!(grant.state,KeyStatus::Revoked{effective_at} if now>=effective_at) {
            return Err(Error("publisher_revoked"));
        }
        Ok(())
    }
    fn licence(&self, manifest: &Manifest) -> Result<(), Error> {
        if self
            .document
            .licences
            .binary_search(&manifest.licence.expression)
            .is_err()
            || manifest
                .licence
                .attribution
                .iter()
                .any(|a| a.trim().is_empty())
        {
            return Err(Error("publication_licence_review_required"));
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Rights {
    RedistributionPermitted,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentDocument {
    expires_at: u64,
    not_before: u64,
    package: PackageId,
    policy: PolicyId,
    registry: String,
    review: EvidenceId,
    rights: Rights,
    schema: String,
}
#[derive(Debug)]
pub struct PublicationIntent {
    document: IntentDocument,
    canonical: Vec<u8>,
    id: EvidenceId,
}
impl PublicationIntent {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_INTENT {
            return Err(Error("publication_intent_limit"));
        }
        let document: IntentDocument =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_publication_intent"))?;
        if document.schema != "unimatrix.publication-intent.v1" {
            return Err(Error("unsupported_publication_intent"));
        }
        RegistryId::parse(&document.registry)?;
        if document.not_before >= document.expires_at {
            return Err(Error("invalid_publication_window"));
        }
        let canonical =
            serde_json::to_vec(&document).map_err(|_| Error("invalid_publication_intent"))?;
        let id = EvidenceId::of(&canonical).map_err(|e| Error(e.code()))?;
        Ok(Self {
            document,
            canonical,
            id,
        })
    }
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
    pub fn id(&self) -> EvidenceId {
        self.id
    }
}
pub fn sign(intent: &PublicationIntent, seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign_payload(intent.canonical(), PAYLOAD_TYPE, seed)
}
/// Only a complete current policy decision can construct this mutation input.
/// No Deserialize implementation or public constructor exists.
/// ```compile_fail
/// let ready: unimatrix_attestation::publication::PublicationReady = serde_json::from_str("{}").unwrap();
/// ```
pub struct PublicationReady<'a> {
    bundle: &'a IntegrityChecked,
    intent: PublicationIntent,
    policy: PolicyId,
    key: PublicKey,
    at: u64,
}
impl PublicationReady<'_> {
    pub fn bundle(&self) -> &IntegrityChecked {
        self.bundle
    }
    pub fn intent(&self) -> &PublicationIntent {
        &self.intent
    }
    pub fn policy(&self) -> PolicyId {
        self.policy
    }
    pub fn key(&self) -> PublicKey {
        self.key
    }
    pub fn evaluated_at(&self) -> u64 {
        self.at
    }
}
pub fn authorise<'a>(
    bundle: &'a IntegrityChecked,
    review: &[u8],
    envelope: &[u8],
    key: PublicKey,
    policy: &PublicationPolicy,
    now: u64,
) -> Result<PublicationReady<'a>, Error> {
    policy.publisher(&key, now)?;
    let payload = verify_payload(envelope, PAYLOAD_TYPE, key.bytes())?;
    let intent = PublicationIntent::from_json(&payload)?;
    if payload != intent.canonical() {
        return Err(Error("noncanonical_publication_intent"));
    }
    let checked = disclosure::assess(bundle, review).map_err(|e| Error(e.code()))?;
    if intent.document.package != bundle.id()
        || intent.document.policy != policy.id()
        || intent.document.registry != policy.registry().as_str()
        || intent.document.review != checked.review_id()
    {
        return Err(Error("publication_binding_mismatch"));
    }
    if now < intent.document.not_before || now >= intent.document.expires_at {
        return Err(Error("publication_intent_outside_window"));
    }
    if checked.finding != disclosure::Finding::NoRestrictionsReported {
        return Err(Error("publication_disclosure_rejected"));
    }
    policy.licence(bundle.manifest())?;
    for object in bundle.objects() {
        if object.id().kind() == Kind::Package {
            let parent = Manifest::from_canonical(object.bytes()).map_err(|e| Error(e.code()))?;
            policy.licence(&parent)?;
        }
    }
    Ok(PublicationReady {
        bundle,
        intent,
        policy: policy.id(),
        key,
        at: now,
    })
}
