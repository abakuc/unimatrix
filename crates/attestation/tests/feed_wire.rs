use serde_json::json;
use unimatrix_attestation::{
    checkpoint,
    feed::CheckedPrefix,
    feed_wire::{CONTROL_LIMIT, Negotiated},
    public_key,
    publication::RegistryId,
};
use unimatrix_core::{PackageId, PolicyId, log::LogSnapshot};

#[test]
fn replay_only_contiguous_pages_under_pinned_scope() {
    let key = [32; 32];
    let mut log = LogSnapshot::new(format!("log:{:064x}", 5).parse().unwrap());
    let initial = log.checkpoint().unwrap();
    let anchor = CheckedPrefix::restore(
        log.log(),
        &public_key(&key),
        initial.id(),
        &checkpoint::sign(&initial, &key).unwrap(),
        &[],
    )
    .unwrap();
    let registry = RegistryId::parse(&format!("registry:{:064x}", 4)).unwrap();
    let policy = PolicyId::of(b"pin").unwrap();
    let caps = json!({"schema":"unimatrix.registry-capabilities.v1","registry":registry.as_str(),"publication_policy":policy,"log":log.log().to_string(),"page_limit":16,"capacity":128,"hints":false,"max_packet_bytes":25165824,"max_bundle_bytes":16777216,"max_packages":128,"operations":["retrieve"],"proof_execution":false,"private_tenants":false,"registration_schema":"/registrations/schema","registration_enabled":false});
    let open = |bytes: &[u8]| Negotiated::open(&anchor, &registry, policy, bytes);
    let session = open(caps.to_string().as_bytes()).unwrap();
    let mut wrong = caps.clone();
    wrong["log"] = json!(format!("log:{:064x}", 6));
    assert!(open(wrong.to_string().as_bytes()).is_err());
    assert!(open(&vec![b' '; CONTROL_LIMIT + 1]).is_err());
    let ids: Vec<_> = (0..17u8).map(|i| PackageId::of(&[i]).unwrap()).collect();
    for id in &ids {
        log = log
            .append(log.root(), log.size(), id.to_string().as_bytes())
            .unwrap();
    }
    let end = log.checkpoint().unwrap();
    let envelope = checkpoint::sign(&end, &key).unwrap();
    let proof = json!({"old":initial.id(),"target":end.id(),"path":[]}).to_string();
    let start = || {
        session
            .begin(end.id(), &envelope, proof.as_bytes())
            .unwrap()
    };
    assert!(
        session
            .begin(initial.id(), &envelope, proof.as_bytes())
            .is_err()
    );
    let page = |range: std::ops::Range<usize>| {
        let entries=range.map(|index|json!({"index":index,"package":ids[index],"path":log.inclusion(index as u64).unwrap().iter().map(ToString::to_string).collect::<Vec<_>>()})).collect::<Vec<_>>();
        json!({"target":end.id(),"entries":entries}).to_string()
    };
    let first = page(0..16);
    let last = page(16..17);
    let resume = || start().accept(0, 16, first.as_bytes()).unwrap();
    assert!(resume().finish().is_err());
    assert!(resume().accept(0, 16, first.as_bytes()).is_err());
    assert!(start().accept(0, 17, page(0..17).as_bytes()).is_err());
    assert!(start().accept(0, 1, first.as_bytes()).is_err());
    assert!(start().accept(0, 1, last.as_bytes()).is_err());
    assert!(
        resume()
            .accept(
                16,
                1,
                last.replace("\"index\":16", "\"index\":16,\"index\":16")
                    .as_bytes()
            )
            .is_err()
    );
    assert!(
        resume()
            .accept(
                16,
                1,
                last.replace(&end.id().to_string(), &initial.id().to_string())
                    .as_bytes()
            )
            .is_err()
    );
    let verified = resume()
        .accept(16, 1, last.as_bytes())
        .unwrap()
        .finish()
        .unwrap();
    assert_eq!(verified.envelope(), envelope);
    assert_eq!(verified.snapshot().root(), log.root());
    assert_eq!(anchor.snapshot().size(), 0);
}
