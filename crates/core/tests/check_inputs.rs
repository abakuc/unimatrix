mod fixture;
use fixture::fixture;
use unimatrix_core::*;

fn expected(b: &IntegrityChecked) -> ExpectedCheckInputs {
    let m = b.manifest();
    ExpectedCheckInputs {
        package: b.id(),
        proof: m.proofs[0],
        statement: m.statements[0],
        policy: m.policy,
        configuration: m.environment.configuration,
        dependencies: m.environment.dependencies,
        toolchain: m.environment.toolchain,
    }
}

#[test]
fn selection_binds_every_input_without_mutation() {
    let (mut m, original) = fixture();
    let objects: Vec<_> = original
        .into_iter()
        .map(|o| Object::new(o.id().kind(), o.id().kind().as_str().as_bytes().to_vec()).unwrap())
        .collect();
    m.proofs = vec![ProofId::of(b"proof").unwrap()];
    m.statements = vec![StatementId::of(b"statement").unwrap()];
    m.specifications = vec![SpecificationId::of(b"specification").unwrap()];
    m.policy = PolicyId::of(b"policy").unwrap();
    m.environment.configuration = ConfigurationId::of(b"configuration").unwrap();
    m.environment.dependencies = DependencyId::of(b"dependency").unwrap();
    m.environment.toolchain = ToolchainId::of(b"toolchain").unwrap();
    let b = IntegrityChecked::from_objects(m, objects).unwrap();
    let before = b.encode().unwrap();
    let e = expected(&b);
    let bound = b.bind_check_inputs(e).unwrap();
    assert_eq!(bound.expected(), e);
    for (id, bytes) in [
        (e.proof.object_id(), bound.proof()),
        (e.statement.object_id(), bound.statement()),
        (e.policy.object_id(), bound.policy()),
        (e.configuration.object_id(), bound.configuration()),
        (e.dependencies.object_id(), bound.dependencies()),
        (e.toolchain.object_id(), bound.toolchain()),
    ] {
        assert_eq!(bytes, b.object(id).unwrap().bytes());
    }
    assert_eq!(before, b.encode().unwrap());
    let mut cases = Vec::new();
    let mut changed = e;
    changed.package = PackageId::of(b"wrong").unwrap();
    cases.push((changed, "package_mismatch"));
    let mut changed = e;
    changed.proof = ProofId::of(b"wrong").unwrap();
    cases.push((changed, "proof_mismatch"));
    let mut changed = e;
    changed.statement = StatementId::of(b"wrong").unwrap();
    cases.push((changed, "statement_mismatch"));
    let mut changed = e;
    changed.policy = PolicyId::of(b"wrong").unwrap();
    cases.push((changed, "policy_mismatch"));
    let mut changed = e;
    changed.configuration = ConfigurationId::of(b"wrong").unwrap();
    cases.push((changed, "configuration_mismatch"));
    let mut changed = e;
    changed.dependencies = DependencyId::of(b"wrong").unwrap();
    cases.push((changed, "dependencies_mismatch"));
    let mut changed = e;
    changed.toolchain = ToolchainId::of(b"wrong").unwrap();
    cases.push((changed, "toolchain_mismatch"));
    for (changed, code) in cases {
        assert_eq!(b.bind_check_inputs(changed).unwrap_err().code(), code);
    }
}

#[test]
fn parent_artifacts_do_not_satisfy_root_requirements() {
    let (parent, mut objects) = fixture();
    let mut child = parent.clone();
    child.parents = vec![parent.id().unwrap()];
    objects.push(Object::new(Kind::Package, parent.canonical_bytes().unwrap()).unwrap());
    for kind in [Kind::Proof, Kind::Statement] {
        objects.push(Object::new(kind, b"child artifact".to_vec()).unwrap());
    }
    child.proofs = vec![ProofId::of(b"child artifact").unwrap()];
    child.statements = vec![StatementId::of(b"child artifact").unwrap()];
    let bundle = IntegrityChecked::from_objects(child, objects).unwrap();
    let mut e = expected(&bundle);
    e.proof = parent.proofs[0];
    assert!(bundle.object(e.proof.object_id()).is_some());
    assert_eq!(
        bundle.bind_check_inputs(e).unwrap_err().code(),
        "proof_mismatch"
    );
    let mut e = expected(&bundle);
    e.statement = parent.statements[0];
    assert!(bundle.object(e.statement.object_id()).is_some());
    assert_eq!(
        bundle.bind_check_inputs(e).unwrap_err().code(),
        "statement_mismatch"
    );
}
