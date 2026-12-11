use unimatrix_core::*;
pub fn fixture() -> (Manifest, Vec<Object>) {
    let kinds = [
        Kind::Configuration,
        Kind::Dependency,
        Kind::Toolchain,
        Kind::Policy,
        Kind::Proof,
        Kind::Specification,
        Kind::Statement,
    ];
    let objects = kinds
        .into_iter()
        .map(|k| Object::new(k, b"fixture; not a checked proof".to_vec()).unwrap())
        .collect();
    let bytes = b"fixture; not a checked proof";
    (
        Manifest {
            dependencies: vec![],
            environment: Environment {
                configuration: ConfigurationId::of(bytes).unwrap(),
                dependencies: DependencyId::of(bytes).unwrap(),
                toolchain: ToolchainId::of(bytes).unwrap(),
            },
            evidence: vec![],
            licence: Licence {
                attribution: vec!["Abakuc".into()],
                expression: "MIT".into(),
            },
            name: "integrity fixture".into(),
            parents: vec![],
            policy: PolicyId::of(bytes).unwrap(),
            proofs: vec![ProofId::of(bytes).unwrap()],
            schema: "unimatrix.package.v1".into(),
            specifications: vec![SpecificationId::of(bytes).unwrap()],
            statements: vec![StatementId::of(bytes).unwrap()],
            subjects: vec![],
        },
        objects,
    )
}
