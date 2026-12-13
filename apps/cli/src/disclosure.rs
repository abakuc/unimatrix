use crate::{Failure, read};
use std::path::Path;
use unimatrix_core::disclosure::{self, Finding, MAX_REVIEW};
use unimatrix_core::{IntegrityChecked, MAX_BUNDLE, PackageId};

fn bundle(path: &str, expected: &str) -> Result<IntegrityChecked, Failure> {
    let expected: PackageId = expected.parse()?;
    Ok(IntegrityChecked::decode(
        &read(Path::new(path), MAX_BUNDLE)?,
        Some(expected),
    )?)
}
pub fn inventory(path: &str, expected: &str, output: &str) -> Result<String, Failure> {
    if !cfg!(target_os = "linux") {
        return Err(Failure {
            code: "private_output_unsupported",
            exit: 3,
        });
    }
    let checked = bundle(path, expected)?;
    crate::signatures::create(output, &disclosure::inventory(&checked)?)?;
    Ok(
        serde_json::json!({"schema":"unimatrix.disclosure-inventory.v1","package":checked.id(),
        "review":"unreviewed","authorisation":"not_evaluated","licensing_rights":"not_evaluated",
        "execution":"not_performed","publication":"not_performed","mathematical":"not_evaluated"})
        .to_string(),
    )
}
pub fn check(path: &str, expected: &str, review: &str) -> Result<(String, u8), Failure> {
    let checked = bundle(path, expected)?;
    let assessment = disclosure::assess(&checked, &read(Path::new(review), MAX_REVIEW)?)?;
    let exit = if assessment.finding == Finding::NoRestrictionsReported {
        0
    } else {
        5
    };
    Ok((serde_json::json!({"schema":"unimatrix.disclosure-assessment.v1","assessment":assessment,
        "scope":"supplied_review_coverage","authorisation":"not_evaluated","licensing_rights":"not_evaluated",
        "execution":"not_performed","publication":"not_performed","mathematical":"not_evaluated"}).to_string(),exit))
}
