mod fixture;
use unimatrix_core::*;

#[test]
fn forks_preserve_parent_licence_profile_and_recursive_history() {
    for expression in ["MIT", "", "GPL-3.0-only OR MIT"] {
        for profile in [BundleProfile::Compact, BundleProfile::ProofTerms] {
            let (mut manifest, objects) = fixture::fixture();
            manifest.licence.expression = expression.into();
            manifest
                .licence
                .attribution
                .push("Original contributor".into());
            let parent =
                IntegrityChecked::from_objects_with_profile(profile, manifest, objects).unwrap();
            let original = parent.encode().unwrap();
            let fork = parent.fork("community fork".into()).unwrap();
            assert_ne!(fork.id(), parent.id());
            assert_eq!(fork.profile(), profile);
            assert_eq!(fork.manifest().parents, [parent.id()]);
            assert_eq!(fork.manifest().licence.expression, expression);
            assert_eq!(
                fork.manifest().licence.attribution,
                parent.manifest().licence.attribution
            );
            assert_eq!(
                fork.object(parent.id().object_id()).unwrap().bytes(),
                parent.manifest().canonical_bytes().unwrap()
            );
            let child = fork.fork("second generation".into()).unwrap();
            let nodes = child.lineage().unwrap();
            assert_eq!(nodes.len(), 3);
            assert_eq!(
                nodes
                    .iter()
                    .find(|n| n.package == fork.id())
                    .unwrap()
                    .parents,
                [parent.id()]
            );
            assert_eq!(parent.encode().unwrap(), original);
            IntegrityChecked::decode(&child.encode().unwrap(), Some(child.id())).unwrap();
            assert_eq!(
                parent.fork(String::new()).unwrap_err().code(),
                "invalid_metadata"
            );
        }
    }
}
#[test]
fn evidence_is_exactly_bound_and_does_not_change_parent() {
    let (mut manifest, mut objects) = fixture::fixture();
    let subject = SubjectId::of(b"implementation").unwrap();
    manifest.subjects.push(subject);
    objects.push(Object::new(Kind::Subject, b"implementation".to_vec()).unwrap());
    let parent = IntegrityChecked::from_objects(manifest, objects).unwrap();
    let original = parent.encode().unwrap();
    let child = parent
        .attach_evidence(subject, b"unverified claim".to_vec())
        .unwrap();
    assert_eq!(child.manifest().evidence.len(), 1);
    assert_eq!(child.manifest().evidence[0].subject, subject);
    assert_eq!(child.manifest().parents, [parent.id()]);
    assert_eq!(
        child
            .attach_evidence(subject, b"unverified claim".to_vec())
            .unwrap_err()
            .code(),
        "duplicate_evidence"
    );
    assert_eq!(
        parent
            .attach_evidence(SubjectId::of(b"other").unwrap(), vec![])
            .unwrap_err()
            .code(),
        "evidence_subject_mismatch"
    );
    assert_eq!(parent.encode().unwrap(), original);
    assert_eq!(
        parent
            .attach_evidence(subject, vec![0; MAX_OBJECT + 1])
            .unwrap_err()
            .code(),
        "object_limit"
    );
}
#[test]
fn repeated_forks_obey_existing_depth_bound() {
    let (manifest, objects) = fixture::fixture();
    let mut parent = IntegrityChecked::from_objects(manifest, objects).unwrap();
    for _ in 0..32 {
        parent = parent.fork("next".into()).unwrap();
    }
    assert_eq!(
        parent.fork("too deep".into()).unwrap_err().code(),
        "dependency_depth_limit"
    );
}
