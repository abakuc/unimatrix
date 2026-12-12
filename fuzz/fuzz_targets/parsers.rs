#![no_main]
use libfuzzer_sys::fuzz_target;
use unimatrix_core::{IntegrityChecked, Manifest, checkpoint::Checkpoint, log::LogSnapshot};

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
    // Includes strict envelope, policy, Merkle and witness dispatch parsers.
    let _ = unimatrix_wasm::verify(data);
});
