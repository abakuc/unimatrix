#[path = "../../core/tests/fixture/mod.rs"]
mod fixture;
use serde_json::{Value, json};
use unimatrix_attestation::{policy::PublicKey, publication::*};
use unimatrix_core::{IntegrityChecked, disclosure};

const SEED: [u8; 32] = [53; 32];
fn key_text() -> String {
    format!(
        "ed25519:{}",
        unimatrix_attestation::public_key(&SEED)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
fn policy_document() -> Value {
    json!({"licences":["MIT"],"publishers":[{"key":key_text(),"state":{"status":"active"},"valid_from":10,"valid_until":90}],"registry":format!("registry:{}","a".repeat(64)),"schema":"unimatrix.publication-policy.v1","valid_from":5,"valid_until":100})
}
fn policy(v: &Value) -> PublicationPolicy {
    PublicationPolicy::from_json(&serde_json::to_vec(v).unwrap()).unwrap()
}
fn package() -> IntegrityChecked {
    let (m, o) = fixture::fixture();
    IntegrityChecked::from_objects(m, o)
        .unwrap()
        .fork("public fork".into())
        .unwrap()
}
fn review(bundle: &IntegrityChecked) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&disclosure::inventory(bundle).unwrap()).unwrap();
    for r in v["records"].as_array_mut().unwrap() {
        r["decision"] = json!("cleared");
    }
    serde_json::to_vec(&v).unwrap()
}
fn intent(bundle: &IntegrityChecked, review: &[u8], p: &PublicationPolicy) -> Value {
    json!({"expires_at":80,"not_before":20,"package":bundle.id(),"policy":p.id(),"registry":p.registry().as_str(),"review":disclosure::assess(bundle,review).unwrap().review_id(),"rights":"redistribution_permitted","schema":"unimatrix.publication-intent.v1"})
}
fn envelope(v: &Value) -> Vec<u8> {
    sign(
        &PublicationIntent::from_json(&serde_json::to_vec(v).unwrap()).unwrap(),
        &SEED,
    )
    .unwrap()
}
fn admitted(
    bundle: &IntegrityChecked,
    review: &[u8],
    v: &Value,
    p: &PublicationPolicy,
    now: u64,
) -> bool {
    authorise(
        bundle,
        review,
        &envelope(v),
        PublicKey::parse(&key_text()).unwrap(),
        p,
        now,
    )
    .is_ok()
}
#[test]
fn exact_intent_windows_and_every_binding_are_required() {
    let b = package();
    let r = review(&b);
    let p = policy(&policy_document());
    let v = intent(&b, &r, &p);
    for time in 0..=101 {
        assert_eq!(
            admitted(&b, &r, &v, &p, time),
            (20..80).contains(&time),
            "time {time}"
        );
    }
    for (field, replacement) in [
        (
            "package",
            json!(unimatrix_core::PackageId::of(b"other").unwrap()),
        ),
        (
            "policy",
            json!(unimatrix_core::PolicyId::of(b"other").unwrap()),
        ),
        (
            "review",
            json!(unimatrix_core::EvidenceId::of(b"other").unwrap()),
        ),
        ("registry", json!(format!("registry:{}", "b".repeat(64)))),
    ] {
        let mut wrong = v.clone();
        wrong[field] = replacement;
        assert!(!admitted(&b, &r, &wrong, &p, 30), "{field}");
    }
    let ready = authorise(
        &b,
        &r,
        &envelope(&v),
        PublicKey::parse(&key_text()).unwrap(),
        &p,
        30,
    )
    .unwrap();
    assert_eq!(ready.bundle().id(), b.id());
    assert_eq!(ready.policy(), p.id());
    assert_eq!(ready.evaluated_at(), 30);
    let wrong_key = PublicKey::parse(&format!(
        "ed25519:{}",
        unimatrix_attestation::public_key(&[54; 32])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
    .unwrap();
    assert!(authorise(&b, &r, &envelope(&v), wrong_key, &p, 30).is_err());
    let mut broken = envelope(&v);
    broken[0] = b'!';
    assert!(
        authorise(
            &b,
            &r,
            &broken,
            PublicKey::parse(&key_text()).unwrap(),
            &p,
            30
        )
        .is_err()
    );
}
#[test]
fn signed_disclosure_claims_cannot_bypass_any_restricted_ancestor() {
    let b = package();
    let r = review(&b);
    let p = policy(&policy_document());
    let base: Value = serde_json::from_slice(&r).unwrap();
    for i in 0..base["records"].as_array().unwrap().len() {
        for decision in ["restricted", "unreviewed"] {
            let mut changed = base.clone();
            changed["records"][i]["decision"] = json!(decision);
            let bytes = serde_json::to_vec(&changed).unwrap();
            let v = intent(&b, &bytes, &p);
            assert!(!admitted(&b, &bytes, &v, &p, 30), "record {i} {decision}");
        }
        let mut missing = base.clone();
        missing["records"].as_array_mut().unwrap().remove(i);
        assert!(
            authorise(
                &b,
                &serde_json::to_vec(&missing).unwrap(),
                &envelope(&intent(&b, &r, &p)),
                PublicKey::parse(&key_text()).unwrap(),
                &p,
                30
            )
            .is_err()
        );
    }
}
#[test]
fn revocation_and_license_policy_are_current_explicit_inputs() {
    let b = package();
    let r = review(&b);
    let mut d = policy_document();
    d["publishers"][0]["state"] = json!({"status":"revoked","effective_at":40});
    let p = policy(&d);
    let v = intent(&b, &r, &p);
    assert!(admitted(&b, &r, &v, &p, 39));
    assert!(!admitted(&b, &r, &v, &p, 40));
    d["licences"] = json!(["BSD-3-Clause"]);
    let p = policy(&d);
    let v = intent(&b, &r, &p);
    assert!(!admitted(&b, &r, &v, &p, 30));
    d["licences"] = json!(["this is not an SPDX expression"]);
    assert!(PublicationPolicy::from_json(&serde_json::to_vec(&d).unwrap()).is_err());
}
#[test]
fn malformed_documents_never_construct_ready_states() {
    let p = policy(&policy_document());
    let b = package();
    let r = review(&b);
    let v = intent(&b, &r, &p);
    for (field, value) in [
        ("rights", json!("unspecified")),
        ("schema", json!("other")),
        ("expires_at", json!(20)),
        ("registry", json!("registry:bad")),
        ("extra", json!(true)),
    ] {
        let mut d = v.clone();
        d[field] = value;
        assert!(PublicationIntent::from_json(&serde_json::to_vec(&d).unwrap()).is_err());
    }
    let canonical = PublicationIntent::from_json(&serde_json::to_vec(&v).unwrap()).unwrap();
    let duplicate = String::from_utf8(canonical.canonical().to_vec())
        .unwrap()
        .replacen('{', "{\"schema\":\"other\",", 1);
    assert!(PublicationIntent::from_json(duplicate.as_bytes()).is_err());
    assert!(PublicationIntent::from_json(&vec![b' '; MAX_INTENT + 1]).is_err());
    assert!(PublicationPolicy::from_json(&vec![b' '; MAX_POLICY + 1]).is_err());
}
