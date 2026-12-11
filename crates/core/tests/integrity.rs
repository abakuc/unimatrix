mod fixture;
use fixture::fixture;
use proptest::prelude::*;
use unimatrix_core::*;

#[test]
fn bundle_rejects_every_truncation_tampering_and_extra_bytes() {
    let (manifest, objects) = fixture();
    let bundle = IntegrityChecked::from_objects(manifest, objects).unwrap();
    let bytes = bundle.encode().unwrap();
    assert_eq!(
        IntegrityChecked::decode(&bytes, Some(bundle.id()))
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    for n in 0..bytes.len() {
        assert!(
            IntegrityChecked::decode(&bytes[..n], None).is_err(),
            "prefix {n}"
        );
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(IntegrityChecked::decode(&extra, None).is_err());
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        IntegrityChecked::decode(&changed, None).unwrap_err().code(),
        "object_digest_mismatch"
    );
    assert_eq!(
        IntegrityChecked::decode(&bytes, Some(PackageId::of(b"wrong").unwrap()))
            .unwrap_err()
            .code(),
        "package_mismatch"
    );
    let mut huge = bytes;
    huge[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        IntegrityChecked::decode(&huge, None).unwrap_err().code(),
        "manifest_limit"
    );
}

#[test]
fn exact_closure_and_evidence_binding() {
    let (m, mut objects) = fixture();
    let missing = objects.pop().unwrap();
    assert_eq!(
        IntegrityChecked::from_objects(m.clone(), objects.clone())
            .unwrap_err()
            .code(),
        "missing_object"
    );
    objects.push(missing.clone());
    objects.push(missing);
    assert_eq!(
        IntegrityChecked::from_objects(m.clone(), objects)
            .unwrap_err()
            .code(),
        "duplicate_object"
    );
    let (_, mut objects) = fixture();
    objects.push(Object::new(Kind::Subject, vec![]).unwrap());
    assert_eq!(
        IntegrityChecked::from_objects(m.clone(), objects)
            .unwrap_err()
            .code(),
        "unused_object"
    );
    let mut m = m;
    m.evidence.push(EvidenceBinding {
        artifact: EvidenceId::of(b"claims").unwrap(),
        subject: SubjectId::of(b"wrong").unwrap(),
    });
    assert_eq!(
        m.canonical_bytes().unwrap_err().code(),
        "evidence_subject_mismatch"
    );
}

#[test]
fn canonical_schema_rejects_ambiguous_inputs() {
    let (mut m, _) = fixture();
    m.name = "\"\\\n\t\u{000f}é😀</script>\u{2028}".into();
    let bytes = m.canonical_bytes().unwrap();
    assert_eq!(Manifest::from_canonical(&bytes).unwrap().name, m.name);
    let text = String::from_utf8(bytes.clone()).unwrap();
    for input in [format!(" {text}"), text.replace("é", "\\u00e9")] {
        assert!(Manifest::from_json(input.as_bytes()).is_ok());
        assert!(Manifest::from_canonical(input.as_bytes()).is_err());
    }
    for prefix in ["\"name\":\"duplicate\",", "\"unknown\":\"x\","] {
        let input = format!("{{{prefix}{}", &text[1..]);
        assert!(Manifest::from_json(input.as_bytes()).is_err());
    }
    for replacement in ["null", "1", "\"\\ud800\""] {
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["name"] = serde_json::Value::String("REPLACE".into());
        let input = value.to_string().replace("\"REPLACE\"", replacement);
        assert!(Manifest::from_json(input.as_bytes()).is_err());
    }
}

#[test]
fn typed_ids_and_limits() {
    let id = ProofId::of(b"x").unwrap().to_string();
    assert!(id.parse::<StatementId>().is_err());
    for bad in [
        id.replace("sha256", "sha1"),
        id.to_uppercase(),
        format!("{id}:extra"),
        id[..id.len() - 1].to_owned(),
    ] {
        assert!(bad.parse::<ObjectId>().is_err());
    }
    assert!(ObjectId::of(Kind::Proof, &vec![0; MAX_OBJECT + 1]).is_err());
    assert!(Manifest::from_json(&vec![b' '; MAX_MANIFEST + 1]).is_err());
    assert!(IntegrityChecked::decode(&vec![0; MAX_BUNDLE + 1], None).is_err());
}

#[test]
fn fork_preserves_parent_and_licence_and_bounds_ancestry() {
    let (mut parent, mut objects) = fixture();
    parent.licence.expression = "BSD-3-Clause".into();
    let original = parent.canonical_bytes().unwrap();
    let original_id = parent.id().unwrap();
    for n in 1..=33 {
        let parent_object = Object::new(Kind::Package, parent.canonical_bytes().unwrap()).unwrap();
        objects.push(parent_object);
        let mut child = parent.clone();
        child.parents = vec![parent.id().unwrap()];
        child.name = format!("fork {n}");
        let result = IntegrityChecked::from_objects(child.clone(), objects.clone());
        if n <= 32 {
            assert!(result.is_ok(), "depth {n}");
        } else {
            assert_eq!(result.unwrap_err().code(), "dependency_depth_limit");
        }
        parent = child;
    }
    let retained = objects
        .iter()
        .find(|o| o.id() == original_id.object_id())
        .unwrap();
    assert_eq!(retained.bytes(), original);
    assert_eq!(
        Manifest::from_canonical(retained.bytes())
            .unwrap()
            .licence
            .expression,
        "BSD-3-Clause"
    );
}

#[test]
fn independent_vectors() {
    let canonical = include_bytes!("../../../conformance/manifest.json");
    assert_eq!(
        Manifest::from_canonical(canonical)
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        canonical
    );
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../conformance/identity.json")).unwrap();
    for v in vectors.as_array().unwrap() {
        let actual = ObjectId::of(
            v["kind"].as_str().unwrap().parse().unwrap(),
            v["payload"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(actual.to_string(), v["id"].as_str().unwrap());
    }
}

proptest! {
    #[test]
    fn untrusted_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..8192)) {
        let _ = IntegrityChecked::decode(&bytes, None);
        let _ = Manifest::from_json(&bytes);
        if let Ok(s) = std::str::from_utf8(&bytes) { let _ = s.parse::<ObjectId>(); }
    }
    #[test]
    fn arbitrary_names_round_trip(name in ".{1,200}") {
        let (mut m, objects) = fixture(); m.name = name.clone();
        let checked = IntegrityChecked::from_objects(m, objects).unwrap();
        let decoded = IntegrityChecked::decode(&checked.encode().unwrap(), Some(checked.id())).unwrap();
        prop_assert_eq!(&decoded.manifest().name, &name);
    }
}

#[test]
fn profiles_preserve_identity_but_enforce_distinct_bounds() {
    let p = BundleProfile::ProofTerms;
    let (manifest, objects) = fixture();
    let compact = IntegrityChecked::from_objects(manifest.clone(), objects.clone()).unwrap();
    let extended =
        IntegrityChecked::from_objects_with_profile(p, manifest.clone(), objects).unwrap();
    assert_eq!(compact.id(), extended.id());
    assert_eq!(
        &compact.encode().unwrap()[6..],
        &extended.encode().unwrap()[6..]
    );
    assert_eq!(
        IntegrityChecked::decode(&extended.encode().unwrap(), None)
            .unwrap()
            .profile(),
        p
    );
    assert_eq!(
        ProofId::of(b"same").unwrap(),
        ProofId::of_with_profile(p, b"same").unwrap()
    );
    assert!(Object::new(Kind::Proof, vec![0; MAX_OBJECT]).is_ok());
    assert!(Object::new(Kind::Proof, vec![0; MAX_OBJECT + 1]).is_err());
    assert!(Object::new_with_profile(p, Kind::Proof, vec![0; MAX_PROOF_TERM_OBJECT + 1]).is_err());

    let large = Object::new_with_profile(p, Kind::Proof, vec![0; MAX_PROOF_TERM_OBJECT]).unwrap();
    let (mut manifest, mut objects) = fixture();
    objects.retain(|o| o.id().kind() != Kind::Proof);
    manifest.proofs = vec![large.id().to_string().parse().unwrap()];
    objects.push(large);
    assert_eq!(
        IntegrityChecked::from_objects(manifest.clone(), objects.clone())
            .unwrap_err()
            .code(),
        "object_limit"
    );
    let checked = IntegrityChecked::from_objects_with_profile(p, manifest, objects).unwrap();
    let bytes = checked.encode().unwrap();
    assert_eq!(
        IntegrityChecked::decode(&bytes, Some(checked.id()))
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    let mut downgrade = bytes.clone();
    downgrade[5] = 1;
    assert_eq!(
        IntegrityChecked::decode(&downgrade, None)
            .unwrap_err()
            .code(),
        "object_limit"
    );
    let mut unknown = bytes;
    unknown[5] = 3;
    assert_eq!(
        IntegrityChecked::decode(&unknown, None).unwrap_err().code(),
        "unsupported_bundle"
    );
}

#[test]
fn extended_profile_counts_framing_against_total_limit() {
    let p = BundleProfile::ProofTerms;
    let (mut manifest, mut objects) = fixture();
    objects.retain(|o| o.id().kind() != Kind::Proof);
    let existing_bytes: usize = objects.iter().map(|o| o.bytes().len()).sum();
    manifest.proofs.clear();
    for n in 0..4u8 {
        let len = MAX_PROOF_TERM_OBJECT - if n == 3 { existing_bytes } else { 0 };
        let object = Object::new_with_profile(p, Kind::Proof, vec![n; len]).unwrap();
        manifest
            .proofs
            .push(object.id().to_string().parse().unwrap());
        objects.push(object);
    }
    manifest.proofs.sort();
    assert_eq!(
        objects.iter().map(|o| o.bytes().len()).sum::<usize>(),
        MAX_BUNDLE
    );
    assert_eq!(
        IntegrityChecked::from_objects_with_profile(p, manifest, objects)
            .unwrap_err()
            .code(),
        "bundle_limit"
    );
}
