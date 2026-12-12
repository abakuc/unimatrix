//! Inspect authenticated claims without voting on their truth.
use crate::{Error, SignatureCheckedReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use unimatrix_core::ExpectedCheckInputs;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Claim {
    Passed,
    Failed,
    Inconclusive,
    NotEvaluated,
    Restricted,
    Reproduced,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    integrity: Claim,
    mathematical: Claim,
    specification: Claim,
    implementation: Claim,
    empirical: Claim,
}
#[derive(Deserialize)]
struct ClaimedReport {
    results: Claims,
}
#[derive(Debug, Serialize)]
pub struct Observation {
    key: String,
    report_sha256: String,
    claims: Claims,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Agreement {
    NoClaims,
    OneClaim,
    DifferingClaims,
}
#[derive(Debug, Serialize)]
pub struct Dimension {
    agreement: Agreement,
    claims: BTreeSet<Claim>,
}
impl Dimension {
    fn from_claims(claims: impl Iterator<Item = Claim>) -> Self {
        let claims: BTreeSet<_> = claims.collect();
        let agreement = match claims.len() {
            0 => Agreement::NoClaims,
            1 => Agreement::OneClaim,
            _ => Agreement::DifferingClaims,
        };
        Self { agreement, claims }
    }
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Finding {
    NoReports,
    NoDifferingClaims,
    DifferingClaims,
}
#[derive(Debug, Serialize)]
pub struct Inspection {
    pub finding: Finding,
    observations: Vec<Observation>,
    integrity: Dimension,
    mathematical: Dimension,
    specification: Dimension,
    implementation: Dimension,
    empirical: Dimension,
}

pub fn inspect(
    expected: ExpectedCheckInputs,
    reports: &[SignatureCheckedReport],
) -> Result<Inspection, Error> {
    if reports.len() > 64 {
        return Err(Error("policy_report_limit"));
    }
    let mut observations = Vec::with_capacity(reports.len());
    for report in reports {
        if report.expected != expected {
            return Err(Error("report_binding_mismatch"));
        }
        let parsed: ClaimedReport = serde_json::from_slice(report.payload())
            .map_err(|_| Error("unsupported_report_claims"))?;
        observations.push(Observation {
            key: crate::policy::key_text(report.public_key()),
            report_sha256: report.report_sha256(),
            claims: parsed.results,
        });
    }
    let integrity = Dimension::from_claims(observations.iter().map(|o| o.claims.integrity));
    let mathematical = Dimension::from_claims(observations.iter().map(|o| o.claims.mathematical));
    let specification = Dimension::from_claims(observations.iter().map(|o| o.claims.specification));
    let implementation =
        Dimension::from_claims(observations.iter().map(|o| o.claims.implementation));
    let empirical = Dimension::from_claims(observations.iter().map(|o| o.claims.empirical));
    let finding = if observations.is_empty() {
        Finding::NoReports
    } else if [
        &integrity,
        &mathematical,
        &specification,
        &implementation,
        &empirical,
    ]
    .iter()
    .any(|d| d.agreement == Agreement::DifferingClaims)
    {
        Finding::DifferingClaims
    } else {
        Finding::NoDifferingClaims
    };
    Ok(Inspection {
        finding,
        observations,
        integrity,
        mathematical,
        specification,
        implementation,
        empirical,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{public_key, sign_report, verify_report};
    fn checked(claim: Claim) -> SignatureCheckedReport {
        let e = crate::tests::expected();
        let payload = serde_json::json!({"schema":"unimatrix.native-lean-replay.v1","expected":e,
            "results":{"integrity":"passed","mathematical":claim,"specification":"not_evaluated",
            "implementation":"not_evaluated","empirical":"not_evaluated"}})
        .to_string();
        verify_report(
            &sign_report(payload.as_bytes(), e, &[1; 32]).unwrap(),
            e,
            &public_key(&[1; 32]),
        )
        .unwrap()
    }
    #[test]
    fn disagreement_is_not_a_vote_and_empty_is_explicit() {
        let e = crate::tests::expected();
        assert_eq!(inspect(e, &[]).unwrap().finding, Finding::NoReports);
        let claims = [
            Claim::Passed,
            Claim::Failed,
            Claim::Inconclusive,
            Claim::NotEvaluated,
            Claim::Restricted,
            Claim::Reproduced,
        ];
        for a in claims {
            for b in claims {
                let output = inspect(e, &[checked(a), checked(a), checked(b)]).unwrap();
                assert_eq!(output.observations.len(), 3);
                assert_eq!(
                    output.finding,
                    if a == b {
                        Finding::NoDifferingClaims
                    } else {
                        Finding::DifferingClaims
                    }
                );
                let reversed = inspect(e, &[checked(b), checked(a)]).unwrap();
                assert_eq!(output.mathematical.claims, reversed.mathematical.claims);
            }
        }
        let mut wrong = e;
        wrong.package = unimatrix_core::PackageId::of(b"other").unwrap();
        assert_eq!(
            inspect(wrong, &[checked(Claim::Passed)])
                .unwrap_err()
                .code(),
            "report_binding_mismatch"
        );
    }
}
