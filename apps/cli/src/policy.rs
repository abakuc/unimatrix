use crate::{Failure, invalid, read};
use serde::Deserialize;
use std::path::Path;
use unimatrix_attestation::{
    policy::{MAX_POLICY, ProvenancePolicy, PublicKey, Verdict},
    verify_report,
};
use unimatrix_core::{ExpectedCheckInputs, MAX_CHECK_REQUEST};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuppliedReport {
    key: String,
    envelope_base64: String,
}
fn error(e: unimatrix_attestation::Error) -> Failure {
    invalid(e.code())
}
pub fn evaluate(
    request: &str,
    policy: &str,
    reports: &str,
    at: &str,
) -> Result<(String, u8), Failure> {
    let at: u64 = at.parse().map_err(|_| invalid("invalid_evaluation_time"))?;
    let expected = ExpectedCheckInputs::from_json(&read(Path::new(request), MAX_CHECK_REQUEST)?)?;
    let policy =
        ProvenancePolicy::from_json(&read(Path::new(policy), MAX_POLICY)?).map_err(error)?;
    let supplied: Vec<SuppliedReport> =
        serde_json::from_slice(&read(Path::new(reports), 12 * 1024 * 1024)?)
            .map_err(|_| invalid("invalid_policy_reports"))?;
    if supplied.len() > 64 {
        return Err(invalid("policy_report_limit"));
    }
    let mut checked = Vec::new();
    for report in supplied {
        let key = PublicKey::parse(&report.key).map_err(error)?;
        // Decode exact transport bytes; never reserialize an envelope before verification.
        let bytes = base64_decode(&report.envelope_base64)?;
        checked.push(verify_report(&bytes, expected, key.bytes()).map_err(error)?);
    }
    let evaluation = policy.evaluate(expected, &checked, at).map_err(error)?;
    let exit = if evaluation.verdict == Verdict::Satisfied {
        0
    } else {
        5
    };
    Ok((serde_json::json!({"schema":"unimatrix.provenance-evaluation.v1", "expected":expected,
        "scope":"signature_provenance", "evaluation":evaluation, "execution":"not_performed",
        "results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"},
        "operator_independence":"policy_assumption", "signature_time":"not_established"}).to_string(), exit))
}
fn base64_decode(text: &str) -> Result<Vec<u8>, Failure> {
    // Use the attestation transport decoder through its bounded public operation.
    unimatrix_attestation::decode_envelope_transport(text).map_err(error)
}
