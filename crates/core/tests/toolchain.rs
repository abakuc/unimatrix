mod fixture;
use unimatrix_core::*;

fn check(bytes: &[u8]) -> Result<LeanToolchainRequirement, Error> {
    let (mut m, mut objects) = fixture::fixture();
    m.environment.toolchain = ToolchainId::of(bytes).unwrap();
    objects.retain(|o| o.id().kind() != Kind::Toolchain);
    objects.push(Object::new(Kind::Toolchain, bytes.to_vec()).unwrap());
    let expected = ExpectedCheckInputs {
        package: m.id().unwrap(),
        proof: m.proofs[0],
        statement: m.statements[0],
        policy: m.policy,
        configuration: m.environment.configuration,
        dependencies: m.environment.dependencies,
        toolchain: m.environment.toolchain,
    };
    let b = IntegrityChecked::from_objects(m, objects).unwrap();
    LeanToolchainRequirement::from_inputs(&b.bind_check_inputs(expected).unwrap())
}
fn descriptor() -> serde_json::Value {
    serde_json::json!({"schema":"unimatrix.lean-toolchain.v1","version":"4.36.0",
        "target":"x86_64-unknown-linux-gnu",
        "archive_sha256":"2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb",
        "tree_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
}
#[test]
fn exact_profile_only_and_no_authority_from_descriptor() {
    let d = descriptor();
    let requirement = check(&serde_json::to_vec(&d).unwrap()).unwrap();
    assert_eq!(
        requirement.tree_sha256(),
        d["tree_sha256"].as_str().unwrap()
    );
    for field in ["schema", "version", "target", "archive_sha256"] {
        let mut changed = d.clone();
        changed[field] = "different".into();
        assert_eq!(
            check(&serde_json::to_vec(&changed).unwrap())
                .unwrap_err()
                .code(),
            "unsupported_toolchain"
        );
    }
    for value in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"0".repeat(65)] {
        let mut changed = d.clone();
        changed["tree_sha256"] = value.into();
        assert_eq!(
            check(&serde_json::to_vec(&changed).unwrap())
                .unwrap_err()
                .code(),
            "invalid_toolchain_tree_digest"
        );
    }
    for key in [
        "schema",
        "version",
        "target",
        "archive_sha256",
        "tree_sha256",
    ] {
        let mut missing = d.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert_eq!(
            check(&serde_json::to_vec(&missing).unwrap())
                .unwrap_err()
                .code(),
            "invalid_toolchain_descriptor"
        );
    }
    let mut unknown = d.clone();
    unknown["verified"] = true.into();
    assert_eq!(
        check(&serde_json::to_vec(&unknown).unwrap())
            .unwrap_err()
            .code(),
        "invalid_toolchain_descriptor"
    );
    let s = serde_json::to_string(&d).unwrap();
    let duplicate = s.replacen('{', "{\"version\":\"4.36.0\",", 1);
    assert_eq!(
        check(duplicate.as_bytes()).unwrap_err().code(),
        "invalid_toolchain_descriptor"
    );
    assert_eq!(
        check(&vec![b' '; MAX_TOOLCHAIN_DESCRIPTOR + 1])
            .unwrap_err()
            .code(),
        "toolchain_descriptor_limit"
    );
}
