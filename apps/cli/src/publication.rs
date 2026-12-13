use crate::{Failure, invalid, read, signatures};
use std::path::Path;
use unimatrix_attestation::{MAX_ENVELOPE, policy::PublicKey, publication::*};
use unimatrix_core::{IntegrityChecked, MAX_BUNDLE, disclosure::MAX_REVIEW};

pub fn inspect_policy(path: &str) -> Result<String, Failure> {
    let policy = PublicationPolicy::from_json(&read(Path::new(path), MAX_POLICY)?)?;
    Ok(serde_json::json!({"schema":"unimatrix.publication-policy-inspection.v1","policy":policy.id(),"registry":policy.registry().as_str(),"authority":"caller_selected_not_established","publication":"not_performed"}).to_string())
}
pub fn sign_intent(path: &str, key: &str, output: &str) -> Result<String, Failure> {
    let intent = PublicationIntent::from_json(&read(Path::new(path), MAX_INTENT)?)?;
    let seed = signatures::secret(key)?;
    let bytes = sign(&intent, &seed)?;
    signatures::create(output, &bytes)?;
    Ok(serde_json::json!({"schema":"unimatrix.signed-publication-intent.v1","intent":intent.id(),"publication":"not_performed","rights":"publisher_assertion","mathematical":"not_evaluated"}).to_string())
}
pub fn check(
    path: &str,
    expected: &str,
    review: &str,
    envelope: &str,
    key: &str,
    policy: &str,
    at: &str,
) -> Result<String, Failure> {
    let at = at
        .parse::<u64>()
        .map_err(|_| invalid("invalid_evaluation_time"))?;
    let bundle =
        IntegrityChecked::decode(&read(Path::new(path), MAX_BUNDLE)?, Some(expected.parse()?))?;
    let bytes: [u8; 32] = read(Path::new(key), 32)?
        .try_into()
        .map_err(|_| invalid("invalid_public_key"))?;
    let text = format!(
        "ed25519:{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let policy = PublicationPolicy::from_json(&read(Path::new(policy), MAX_POLICY)?)?;
    let checked = authorise(
        &bundle,
        &read(Path::new(review), MAX_REVIEW)?,
        &read(Path::new(envelope), MAX_ENVELOPE)?,
        PublicKey::parse(&text)?,
        &policy,
        at,
    )?;
    Ok(serde_json::json!({"schema":"unimatrix.publication-preflight.v1","package":bundle.id(),"intent":checked.intent().id(),"policy":checked.policy(),"registry":policy.registry().as_str(),"evaluated_at":checked.evaluated_at(),"admission":"satisfied_for_supplied_inputs","publication":"not_performed","rights":"publisher_assertion","policy_authority":"caller_selected","mathematical":"not_evaluated","scope":"preflight only; destination must recheck current authority before commit"}).to_string())
}
