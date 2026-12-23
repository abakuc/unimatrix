//! Synthetic cross-language data. No publisher grant or trusted log comes from the fixture.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use unimatrix_attestation::{
    checkpoint::{self, SignatureCheckedCheckpoint},
    policy::PublicKey,
    public_key,
    publication::{self, PublicationIntent, PublicationPolicy},
};
use unimatrix_core::{
    EvidenceId, IntegrityChecked, PackageId, PolicyId,
    checkpoint::LogId,
    disclosure,
    merkle::{MerkleHash, verify_consistency, verify_inclusion},
};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../conformance/feed-vectors.json")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn decode(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

fn check_framing(record: &Value, kind: &str, pin: [u8; 32]) -> Vec<u8> {
    let key = format!("ed25519:{}", record["public_key_hex"].as_str().unwrap());
    assert_eq!(*PublicKey::parse(&key).unwrap().bytes(), pin);
    let envelope = &record["envelope"];
    assert_eq!(envelope["payloadType"], kind);
    let payload = decode(&envelope["payload"]);
    let mut pae = format!("DSSEv1 {} {kind} {} ", kind.len(), payload.len()).into_bytes();
    pae.extend_from_slice(&payload);
    assert_eq!(pae, decode(&record["pae_base64"]));
    payload
}

#[test]
fn valid_intent_signature_does_not_authorise_placeholder_dependencies() {
    let v = vectors();
    let record = &v["intent"];
    let key = public_key(&[67; 32]);
    let payload = check_framing(record, publication::PAYLOAD_TYPE, key);
    let intent = PublicationIntent::from_json(&payload).unwrap();
    assert_eq!(payload, intent.canonical());
    assert_eq!(record["id"], intent.id().to_string());
    let package = include_str!("../../../conformance/retrieval.expected").trim();
    assert_eq!(v["leaves"][0], package);
    let bundle = IntegrityChecked::decode(
        include_bytes!("../../../conformance/retrieval.umxb"),
        Some(package.parse().unwrap()),
    )
    .unwrap();
    let registry = format!("registry:{}", "a".repeat(64));
    let mut document: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(document["package"], package);
    assert_eq!(document["registry"], registry);
    assert_eq!(document["policy"], json!(PolicyId::of(b"policy").unwrap()));
    assert_eq!(
        document["review"],
        json!(EvidenceId::of(b"review").unwrap())
    );
    let policy = PublicationPolicy::from_json(&bytes(&json!({
        "licences": ["MIT"],
        "publishers": [{
            "key": format!("ed25519:{}", record["public_key_hex"].as_str().unwrap()),
            "state": {"status": "active"}, "valid_from": 1, "valid_until": 200
        }],
        "registry": registry, "schema": "unimatrix.publication-policy.v1",
        "valid_from": 1, "valid_until": 200
    })))
    .unwrap();
    let mut inventory: Value =
        serde_json::from_slice(&disclosure::inventory(&bundle).unwrap()).unwrap();
    for entry in inventory["records"].as_array_mut().unwrap() {
        entry["decision"] = json!("cleared");
    }
    let review = bytes(&inventory);
    let admit = |envelope: &[u8], time| {
        publication::authorise(
            &bundle,
            &review,
            envelope,
            PublicKey::from_bytes(key).unwrap(),
            &policy,
            time,
        )
    };
    // The production verifier reaches binding checks only after authenticating the signature.
    let envelope = bytes(&record["envelope"]);
    assert_eq!(
        admit(&envelope, 10).err().unwrap().code(),
        "publication_binding_mismatch"
    );
    assert_eq!(
        admit(&bytes(&v["first"]["envelope"]), 10)
            .err()
            .unwrap()
            .code(),
        "unsupported_payload_type"
    );

    // Re-sign with the actual synthetic policy and review to isolate the exclusive end.
    document["policy"] = json!(policy.id());
    document["review"] = json!(disclosure::assess(&bundle, &review).unwrap().review_id());
    let bound = PublicationIntent::from_json(&bytes(&document)).unwrap();
    let signed = publication::sign(&bound, &[67; 32]).unwrap();
    assert!(admit(&signed, 10).is_ok());
    assert!(admit(&signed, 99).is_ok());
    assert_eq!(
        admit(&signed, 100).err().unwrap().code(),
        "publication_intent_outside_window"
    );
}

fn verified(record: &Value) -> SignatureCheckedCheckpoint {
    let pin = public_key(&[72; 32]);
    let payload = check_framing(record, checkpoint::PAYLOAD_TYPE, pin);
    let log: LogId = format!("log:{}", "1".repeat(64)).parse().unwrap();
    let envelope = bytes(&record["envelope"]);
    let signed = checkpoint::verify(&envelope, &log, &pin).unwrap();
    assert_eq!(signed.checkpoint().canonical(), payload);
    assert_eq!(record["id"], signed.checkpoint().id().to_string());
    let wrong_log = format!("log:{}", "2".repeat(64)).parse().unwrap();
    assert!(checkpoint::verify(&envelope, &wrong_log, &pin).is_err());
    assert!(checkpoint::verify(&envelope, &log, &public_key(&[67; 32])).is_err());
    assert!(checkpoint::verify(&envelope[..envelope.len() - 1], &log, &pin).is_err());
    let mut changed = record["envelope"].clone();
    let sig = &mut changed["signatures"][0]["sig"];
    let mut raw = decode(sig);
    raw[0] ^= 1;
    *sig = json!(STANDARD.encode(raw));
    assert!(checkpoint::verify(&bytes(&changed), &log, &pin).is_err());
    signed
}

fn path(values: &Value) -> Vec<MerkleHash> {
    values
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().parse().unwrap())
        .collect()
}

#[test]
fn prefix_paths_are_not_interchangeable_and_signed_fork_is_inconsistent() {
    let v = vectors();
    let first = verified(&v["first"]);
    let second = verified(&v["second"]);
    let fork = verified(&v["fork"]);
    let a = first.checkpoint();
    let ab = second.checkpoint();
    let b = fork.checkpoint();
    assert_eq!((a.size(), ab.size(), b.size()), (1, 2, 1));
    let one = include_str!("../../../conformance/retrieval.expected").trim();
    let two = PackageId::of(b"fixture-B").unwrap().to_string();
    assert_eq!(v["leaves"], json!([one, two]));
    assert_eq!(a.root(), MerkleHash::leaf(one.as_bytes()).unwrap());
    let leaf = MerkleHash::leaf(two.as_bytes()).unwrap();
    assert_eq!(b.root(), leaf);
    let inclusion = path(&v["inclusion_index_1_size_2"]);
    let consistency = path(&v["consistency_1_to_2"]);
    verify_inclusion(leaf, 1, 2, ab.root(), &inclusion).unwrap();
    verify_consistency(1, 2, a.root(), ab.root(), &consistency).unwrap();
    assert!(verify_inclusion(leaf, 1, 2, ab.root(), &consistency).is_err());
    assert!(verify_consistency(1, 2, a.root(), ab.root(), &inclusion).is_err());
    let modified = MerkleHash::leaf(format!("{two}\n").as_bytes()).unwrap();
    assert!(verify_inclusion(modified, 1, 2, ab.root(), &inclusion).is_err());
    assert!(verify_consistency(1, 1, a.root(), b.root(), &[]).is_err());
}
