mod fixture;
use serde_json::json;
use unimatrix_core::disclosure::*;
use unimatrix_core::*;

#[test]
fn every_object_including_ancestors_requires_a_review_record() {
    let (manifest, objects) = fixture::fixture();
    let parent = IntegrityChecked::from_objects(manifest, objects).unwrap();
    let child = parent.fork("fork".into()).unwrap();
    let bytes = inventory(&child).unwrap();
    assert_eq!(
        assess(&child, &bytes).unwrap().finding,
        Finding::ReviewIncomplete
    );
    assert_eq!(
        assess(&child, &inventory(&parent).unwrap())
            .unwrap_err()
            .code(),
        "disclosure_package_mismatch"
    );
    let mut cleared: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let records = cleared["records"].as_array_mut().unwrap();
    assert!(
        records
            .iter()
            .any(|r| r["object"] == parent.id().to_string())
    );
    for record in records {
        record["decision"] = json!("cleared");
    }
    assert_eq!(
        assess(&child, &serde_json::to_vec(&cleared).unwrap())
            .unwrap()
            .finding,
        Finding::NoRestrictionsReported
    );
    for i in 0..cleared["records"].as_array().unwrap().len() {
        let mut missing = cleared.clone();
        missing["records"].as_array_mut().unwrap().remove(i);
        assert_eq!(
            assess(&child, &serde_json::to_vec(&missing).unwrap())
                .unwrap_err()
                .code(),
            "disclosure_closure_mismatch"
        );
        for (decision, finding) in [
            ("restricted", Finding::RestrictionsReported),
            ("unreviewed", Finding::ReviewIncomplete),
        ] {
            let mut changed = cleared.clone();
            changed["records"][i]["decision"] = json!(decision);
            assert_eq!(
                assess(&child, &serde_json::to_vec(&changed).unwrap())
                    .unwrap()
                    .finding,
                finding
            );
        }
    }
    let duplicate =
        String::from_utf8(bytes.clone())
            .unwrap()
            .replacen('{', "{\"schema\":\"other\",", 1);
    assert!(assess(&child, duplicate.as_bytes()).is_err());
    assert!(assess(&child, &vec![b' '; MAX_REVIEW + 1]).is_err());
    let mut wrong = cleared.clone();
    wrong["records"][0]["decision"] = json!("approved_by_agent");
    assert!(assess(&child, &serde_json::to_vec(&wrong).unwrap()).is_err());
}
