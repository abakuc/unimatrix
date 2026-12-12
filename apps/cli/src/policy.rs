use crate::{Failure, invalid, read};
use std::path::Path;
use unimatrix_attestation::policy::{MAX_POLICY, ProvenancePolicy, Verdict};
use unimatrix_core::{ExpectedCheckInputs, MAX_CHECK_REQUEST};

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
    let checked = unimatrix_attestation::policy::check_report_transport(
        &read(Path::new(reports), 12 * 1024 * 1024)?,
        expected,
    )
    .map_err(error)?;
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
