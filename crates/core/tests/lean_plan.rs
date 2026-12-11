mod fixture;
use unimatrix_core::*;

fn policy() -> serde_json::Value {
    serde_json::json!({"schema":"unimatrix.lean-export-policy.v1", "theorem_names":["Ledger.transfer'"],
        "permitted_axioms":["Classical.choice", "Quot.sound", "propext"]})
}
fn prepare(bytes: &[u8]) -> Result<LeanExportPlan, Error> {
    let (mut m, mut objects) = fixture::fixture();
    objects.retain(|o| o.id().kind() != Kind::Policy);
    m.policy = PolicyId::of(bytes)?;
    objects.push(Object::new(Kind::Policy, bytes.to_vec())?);
    let expected = ExpectedCheckInputs {
        package: m.id()?,
        proof: m.proofs[0],
        statement: m.statements[0],
        policy: m.policy,
        configuration: m.environment.configuration,
        dependencies: m.environment.dependencies,
        toolchain: m.environment.toolchain,
    };
    let bundle = IntegrityChecked::from_objects(m, objects)?;
    LeanExportPlan::prepare(&bundle.bind_check_inputs(expected)?)
}
#[test]
fn fixed_configuration_preserves_explicit_requirements() {
    let value = policy();
    let plan = prepare(&serde_json::to_vec(&value).unwrap()).unwrap();
    let config: serde_json::Value = serde_json::from_str(plan.comparator_configuration()).unwrap();
    assert_eq!(
        config,
        serde_json::json!({"challenge_module":"Challenge", "solution_module":"Solution",
        "theorem_names":value["theorem_names"], "permitted_axioms":value["permitted_axioms"]})
    );
    let mut value = value;
    value["permitted_axioms"] = serde_json::json!([]);
    assert!(prepare(&serde_json::to_vec(&value).unwrap()).is_ok());
}
#[test]
fn malformed_and_ambiguous_policy_never_prepares() {
    for extra in [
        "external_kernels",
        "enable_nanoda",
        "definition_names",
        "no_sandbox",
        "command",
        "solution_module",
    ] {
        let mut p = policy();
        p[extra] = serde_json::json!("arbitrary");
        assert_eq!(
            prepare(&serde_json::to_vec(&p).unwrap())
                .unwrap_err()
                .code(),
            "invalid_lean_policy"
        );
    }
    for bad in [
        b"null".as_slice(),
        b"{}",
        b"{",
        b"{\"schema\":\"x\",\"schema\":\"y\",\"theorem_names\":[],\"permitted_axioms\":[]}",
    ] {
        assert_eq!(prepare(bad).unwrap_err().code(), "invalid_lean_policy");
    }
    assert_eq!(
        prepare(&vec![b' '; MAX_LEAN_POLICY + 1])
            .unwrap_err()
            .code(),
        "policy_limit"
    );
    let mut p = policy();
    p["schema"] = serde_json::json!("unknown");
    assert_eq!(
        prepare(&serde_json::to_vec(&p).unwrap())
            .unwrap_err()
            .code(),
        "unsupported_lean_policy"
    );
    for names in [
        vec![],
        vec!["x", "x"],
        vec!["z", "a"],
        vec![""],
        vec!["x..y"],
        vec![".x"],
        vec!["x."],
        vec!["1x"],
        vec!["x/y"],
        vec!["x;echo"],
        vec!["λ"],
        vec!["x\n"],
        vec!["x"; 65],
    ] {
        let mut p = policy();
        p["theorem_names"] = serde_json::json!(names);
        assert_eq!(
            prepare(&serde_json::to_vec(&p).unwrap())
                .unwrap_err()
                .code(),
            "invalid_theorem_requirements"
        );
    }
    let mut p = policy();
    p["theorem_names"] = serde_json::json!(["x".repeat(257)]);
    assert_eq!(
        prepare(&serde_json::to_vec(&p).unwrap())
            .unwrap_err()
            .code(),
        "invalid_theorem_requirements"
    );
    for axioms in [
        vec!["sorryAx"],
        vec!["invented"],
        vec!["propext", "propext"],
        vec!["propext", "Quot.sound"],
    ] {
        let mut p = policy();
        p["permitted_axioms"] = serde_json::json!(axioms);
        assert_eq!(
            prepare(&serde_json::to_vec(&p).unwrap())
                .unwrap_err()
                .code(),
            "unsupported_axiom_policy"
        );
    }
}
#[test]
fn request_parser_rejects_ambiguity_and_type_substitution() {
    let (m, _) = fixture::fixture();
    let e = ExpectedCheckInputs {
        package: m.id().unwrap(),
        proof: m.proofs[0],
        statement: m.statements[0],
        policy: m.policy,
        configuration: m.environment.configuration,
        dependencies: m.environment.dependencies,
        toolchain: m.environment.toolchain,
    };
    let bytes = serde_json::to_vec(&e).unwrap();
    assert_eq!(ExpectedCheckInputs::from_json(&bytes).unwrap(), e);
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["statement"] = value["proof"].clone();
    assert!(ExpectedCheckInputs::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    let text = String::from_utf8(bytes).unwrap();
    for prefix in [
        format!("\"package\":\"{}\",", e.package),
        "\"verified\":true,".into(),
    ] {
        assert!(
            ExpectedCheckInputs::from_json(format!("{{{prefix}{}", &text[1..]).as_bytes()).is_err()
        );
    }
    assert_eq!(
        ExpectedCheckInputs::from_json(&vec![b' '; MAX_CHECK_REQUEST + 1])
            .unwrap_err()
            .code(),
        "request_limit"
    );
}
