#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use unimatrix_core::{IntegrityChecked, Manifest, checkpoint::Checkpoint, log::LogSnapshot};

static REVIEW_BUNDLE: LazyLock<IntegrityChecked> = LazyLock::new(|| {
    IntegrityChecked::decode(include_bytes!("../../conformance/retrieval.umxb"), None)
        .expect("public review fuzz fixture must validate")
});

fuzz_target!(|data: &[u8]| {
    // Every successful parse must survive canonical/transport round-trip with its identity.
    if let Ok(bundle) = IntegrityChecked::decode(data, None) {
        let encoded = bundle.encode().expect("validated bundle encodes");
        let decoded =
            IntegrityChecked::decode(&encoded, Some(bundle.id())).expect("bundle round-trip");
        assert_eq!(bundle.id(), decoded.id());
    }
    if let Ok(manifest) = Manifest::from_json(data) {
        let bytes = manifest
            .canonical_bytes()
            .expect("validated manifest encodes");
        let canonical = Manifest::from_canonical(&bytes).expect("canonical manifest reparses");
        assert_eq!(manifest.id(), canonical.id());
    }
    if let Ok(checkpoint) = Checkpoint::from_json(data) {
        let parsed =
            Checkpoint::from_canonical(checkpoint.canonical()).expect("checkpoint round-trip");
        assert_eq!(checkpoint.id(), parsed.id());
    }
    if let Ok(log) = LogSnapshot::decode(data) {
        let encoded = log.encode().expect("validated log encodes");
        let parsed = LogSnapshot::decode(&encoded).expect("log round-trip");
        assert_eq!(log.root(), parsed.root());
        assert_eq!(log.size(), parsed.size());
    }
    if let Ok(release) = unimatrix_attestation::release::Manifest::from_json(data) {
        let parsed = unimatrix_attestation::release::Manifest::from_json(release.canonical())
            .expect("release round-trip");
        assert_eq!(
            release.id().expect("release identity"),
            parsed.id().expect("release identity")
        );
    }
    if let Ok(policy) = unimatrix_attestation::publication::PublicationPolicy::from_json(data) {
        let parsed =
            unimatrix_attestation::publication::PublicationPolicy::from_json(policy.canonical())
                .expect("publication policy round-trip");
        assert_eq!(policy.id(), parsed.id());
    }
    if let Ok(intent) = unimatrix_attestation::publication::PublicationIntent::from_json(data) {
        let parsed =
            unimatrix_attestation::publication::PublicationIntent::from_json(intent.canonical())
                .expect("publication intent round-trip");
        assert_eq!(intent.id(), parsed.id());
    }
    if let Ok(policy) = unimatrix_attestation::registration::Policy::parse(data) {
        let bytes = policy.canonical().expect("registration policy encodes");
        let parsed = unimatrix_attestation::registration::Policy::parse(&bytes)
            .expect("registration policy round-trip");
        assert_eq!(bytes, parsed.canonical().expect("policy re-encodes"));
    }
    if let Ok(state) = unimatrix_attestation::registration::State::parse(data) {
        let bytes = state.canonical().expect("registration state encodes");
        let parsed = unimatrix_attestation::registration::State::parse(&bytes)
            .expect("registration state round-trip");
        assert_eq!(bytes, parsed.canonical().expect("state re-encodes"));
    }
    let _ = unimatrix_attestation::registration::Packet::parse(data);
    // Includes strict envelope, policy, Merkle and witness dispatch parsers.
    let _ = unimatrix_wasm::verify(data);
    let _ = unimatrix_core::disclosure::assess(&REVIEW_BUNDLE, data);
    if let Ok(request) = unimatrix_core::jobs::JobRequest::from_json(data) {
        let parsed = unimatrix_core::jobs::JobRequest::from_json(request.canonical())
            .expect("job request round-trip");
        assert_eq!(request.id(), parsed.id());
    }
    if let Ok(journal) = unimatrix_core::jobs::Journal::from_json(data) {
        let bytes = journal.encode().expect("journal encoding");
        let parsed =
            unimatrix_core::jobs::Journal::from_json(&bytes).expect("journal replay round-trip");
        assert_eq!(journal.state(), parsed.state());
        assert_eq!(journal.request().id(), parsed.request().id());
    }
});
