//! Deterministic signature-provenance policy; no mathematical acceptance.
use crate::{Error, SignatureCheckedReport};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use unimatrix_core::{ExpectedCheckInputs, PolicyId};

pub const MAX_POLICY: usize = 64 * 1024;
const SCHEMA: &str = "unimatrix.report-provenance-policy.v1";

/// A validated Ed25519 key, not an operator identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PublicKey([u8; 32]);
impl PublicKey {
    pub fn parse(value: &str) -> Result<Self, Error> {
        Self::from_bytes(identifier(value, "ed25519:")?)
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Error> {
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error("invalid_public_key"))?;
        if key.is_weak() {
            return Err(Error("weak_public_key"));
        }
        Ok(Self(bytes))
    }
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
pub(crate) fn identifier(value: &str, prefix: &str) -> Result<[u8; 32], Error> {
    let hex = value
        .strip_prefix(prefix)
        .ok_or(Error("invalid_policy_identifier"))?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error("invalid_policy_identifier"));
    }
    let mut bytes = [0; 32];
    for (slot, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *slot = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Ok(bytes)
}
pub(crate) fn key_text(bytes: &[u8; 32]) -> String {
    let mut text = String::from("ed25519:");
    for b in bytes {
        use std::fmt::Write;
        // Writing to a String is infallible.
        let _ = write!(text, "{b:02x}");
    }
    text
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    key: String,
    operator: String,
    valid_from: u64,
    valid_until: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    effective_at: u64,
    key: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    keys: Vec<Key>,
    minimum_operators: usize,
    revocations: Vec<Revocation>,
    schema: String,
    valid_from: u64,
    valid_until: u64,
}
/// Private construction and no Deserialize implementation: JSON must be validated.
pub struct ProvenancePolicy {
    document: Document,
    canonical: Vec<u8>,
    id: PolicyId,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Satisfied,
    ThresholdNotMet,
    PolicyOutsideWindow,
}
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Eligibility {
    Eligible,
    UntrustedKey,
    Revoked,
    KeyOutsideWindow,
    PolicyOutsideWindow,
}
#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReportEligibility {
    key: String,
    report_sha256: String,
    eligibility: Eligibility,
    operator: Option<String>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Evaluation {
    pub policy: PolicyId,
    pub evaluated_at: u64,
    pub verdict: Verdict,
    pub eligible_operators: usize,
    pub reports: Vec<ReportEligibility>,
}
impl ProvenancePolicy {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_POLICY {
            return Err(Error("policy_limit"));
        }
        let document: Document =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_provenance_policy"))?;
        if document.schema != SCHEMA {
            return Err(Error("unsupported_provenance_policy"));
        }
        if document.keys.len() > 128 || document.revocations.len() > 128 {
            return Err(Error("policy_entry_limit"));
        }
        if document.valid_from >= document.valid_until {
            return Err(Error("invalid_policy_window"));
        }
        let mut operators = BTreeSet::new();
        let mut previous: Option<&str> = None;
        for entry in &document.keys {
            PublicKey::parse(&entry.key)?;
            identifier(&entry.operator, "operator:")?;
            if previous.is_some_and(|p| p >= entry.key.as_str()) {
                return Err(Error("policy_keys_not_unique_sorted"));
            }
            if entry.valid_from >= entry.valid_until {
                return Err(Error("invalid_key_window"));
            }
            previous = Some(&entry.key);
            operators.insert(&entry.operator);
        }
        if !(1..=64).contains(&document.minimum_operators)
            || document.minimum_operators > operators.len()
        {
            return Err(Error("invalid_operator_threshold"));
        }
        previous = None;
        for revocation in &document.revocations {
            if previous.is_some_and(|p| p >= revocation.key.as_str()) {
                return Err(Error("revocations_not_unique_sorted"));
            }
            if document
                .keys
                .binary_search_by(|k| k.key.cmp(&revocation.key))
                .is_err()
            {
                return Err(Error("unknown_revocation_key"));
            }
            previous = Some(&revocation.key);
        }
        let canonical =
            serde_json::to_vec(&document).map_err(|_| Error("invalid_provenance_policy"))?;
        let id = PolicyId::of(&canonical).map_err(|_| Error("policy_limit"))?;
        Ok(Self {
            document,
            canonical,
            id,
        })
    }
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
    pub fn id(&self) -> PolicyId {
        self.id
    }
    pub fn evaluate(
        &self,
        expected: ExpectedCheckInputs,
        reports: &[SignatureCheckedReport],
        at: u64,
    ) -> Result<Evaluation, Error> {
        if reports.len() > 64 {
            return Err(Error("policy_report_limit"));
        }
        let active = self.document.valid_from <= at && at < self.document.valid_until;
        let mut operators = BTreeSet::new();
        let mut results = BTreeSet::new();
        for report in reports {
            if report.expected != expected {
                return Err(Error("report_binding_mismatch"));
            }
            let key = key_text(report.public_key());
            let entry = self
                .document
                .keys
                .binary_search_by(|k| k.key.cmp(&key))
                .ok()
                .map(|i| &self.document.keys[i]);
            let revoked = self
                .document
                .revocations
                .binary_search_by(|r| r.key.cmp(&key))
                .ok()
                .is_some_and(|i| self.document.revocations[i].effective_at <= at);
            let eligibility = match entry {
                None => Eligibility::UntrustedKey,
                Some(_) if !active => Eligibility::PolicyOutsideWindow,
                Some(_) if revoked => Eligibility::Revoked,
                Some(k) if at < k.valid_from || at >= k.valid_until => {
                    Eligibility::KeyOutsideWindow
                }
                Some(k) => {
                    operators.insert(&k.operator);
                    Eligibility::Eligible
                }
            };
            results.insert(ReportEligibility {
                key,
                report_sha256: report.report_sha256(),
                eligibility,
                operator: entry.map(|k| k.operator.clone()),
            });
        }
        let verdict = if !active {
            Verdict::PolicyOutsideWindow
        } else if operators.len() >= self.document.minimum_operators {
            Verdict::Satisfied
        } else {
            Verdict::ThresholdNotMet
        };
        Ok(Evaluation {
            policy: self.id,
            evaluated_at: at,
            verdict,
            eligible_operators: operators.len(),
            reports: results.into_iter().collect(),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuppliedReport {
    key: String,
    envelope_base64: String,
}
/// Validate exact DSSE transport bytes and bind every report before policy evaluation.
pub fn check_report_transport(
    bytes: &[u8],
    expected: ExpectedCheckInputs,
) -> Result<Vec<SignatureCheckedReport>, Error> {
    if bytes.len() > 12 * 1024 * 1024 {
        return Err(Error("report_transport_limit"));
    }
    let supplied: Vec<SuppliedReport> =
        serde_json::from_slice(bytes).map_err(|_| Error("invalid_policy_reports"))?;
    if supplied.len() > 64 {
        return Err(Error("policy_report_limit"));
    }
    supplied
        .into_iter()
        .map(|report| {
            let key = PublicKey::parse(&report.key)?;
            let bytes = crate::decode_envelope_transport(&report.envelope_base64)?;
            crate::verify_report(&bytes, expected, key.bytes())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{public_key, sign_report, verify_report};
    use serde_json::json;
    fn policy() -> serde_json::Value {
        let mut keys: Vec<_> = [1, 2, 3].into_iter().map(|seed| json!({
            "key":key_text(&public_key(&[seed;32])), "operator":format!("operator:{:064x}", if seed == 3 {2} else {1}),
            "valid_from":10, "valid_until":90
        })).collect();
        keys.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
        json!({"keys":keys,"minimum_operators":2,"revocations":[],"schema":SCHEMA,"valid_from":5,"valid_until":100})
    }
    fn checked(seed: u8) -> SignatureCheckedReport {
        let e = crate::tests::expected();
        verify_report(
            &sign_report(&crate::tests::report(), e, &[seed; 32]).unwrap(),
            e,
            &public_key(&[seed; 32]),
        )
        .unwrap()
    }
    #[test]
    fn exact_binding_cannot_be_reused_for_another_request() {
        let p = ProvenancePolicy::from_json(&serde_json::to_vec(&policy()).unwrap()).unwrap();
        let mut e = crate::tests::expected();
        e.package = unimatrix_core::PackageId::of(b"another").unwrap();
        assert_eq!(
            p.evaluate(e, &[checked(1)], 20).unwrap_err().code(),
            "report_binding_mismatch"
        );
    }
    #[test]
    fn exhaustive_small_operator_multisets_and_windows() {
        let p = ProvenancePolicy::from_json(&serde_json::to_vec(&policy()).unwrap()).unwrap();
        for a in 1..=4 {
            for b in 1..=4 {
                for c in 1..=4 {
                    for at in [0, 5, 9, 10, 89, 90, 99, 100, u64::MAX] {
                        let reports = [checked(a), checked(b), checked(c)];
                        let observed = p.evaluate(crate::tests::expected(), &reports, at).unwrap();
                        let seeds = [a, b, c];
                        let n = if (10..90).contains(&at) {
                            usize::from(seeds.contains(&1) || seeds.contains(&2))
                                + usize::from(seeds.contains(&3))
                        } else {
                            0
                        };
                        assert_eq!(observed.eligible_operators, n);
                        assert_eq!(
                            observed.verdict,
                            if !(5..100).contains(&at) {
                                Verdict::PolicyOutsideWindow
                            } else if n == 2 {
                                Verdict::Satisfied
                            } else {
                                Verdict::ThresholdNotMet
                            }
                        );
                        let permuted = [checked(c), checked(a), checked(b), checked(a)];
                        assert_eq!(
                            observed,
                            p.evaluate(crate::tests::expected(), &permuted, at).unwrap()
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn strict_policy_and_revocation_boundaries() {
        let mut value = policy();
        value["revocations"] = json!([{"effective_at":20,"key":key_text(&public_key(&[3;32]))}]);
        let p = ProvenancePolicy::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(
            p.evaluate(crate::tests::expected(), &[checked(1), checked(3)], 19)
                .unwrap()
                .verdict,
            Verdict::Satisfied
        );
        assert_eq!(
            p.evaluate(crate::tests::expected(), &[checked(1), checked(3)], 20)
                .unwrap()
                .verdict,
            Verdict::ThresholdNotMet
        );
        let duplicate = String::from_utf8(p.canonical().to_vec()).unwrap().replacen(
            '{',
            "{\"schema\":\"x\",",
            1,
        );
        assert!(ProvenancePolicy::from_json(duplicate.as_bytes()).is_err());
        value["keys"][1] = value["keys"][0].clone();
        assert!(ProvenancePolicy::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = policy();
        value["keys"][0]["valid_until"] = json!(10);
        assert!(ProvenancePolicy::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(ProvenancePolicy::from_json(&vec![b' '; MAX_POLICY + 1]).is_err());
    }
}
