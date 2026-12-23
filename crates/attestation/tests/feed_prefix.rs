use unimatrix_attestation::{
    checkpoint,
    feed::{CAPACITY, CheckedPrefix, Entry, PAGE_LIMIT},
    public_key,
};
use unimatrix_core::{PackageId, log::LogSnapshot, merkle::ConsistencyScope};

const SEED: [u8; 32] = [72; 32];

fn package(n: u64) -> PackageId {
    PackageId::of(&n.to_be_bytes()).unwrap()
}

fn snapshot(ids: &[PackageId]) -> LogSnapshot {
    let mut log = LogSnapshot::new(format!("log:{}", "1".repeat(64)).parse().unwrap());
    for id in ids {
        log = log
            .append(log.root(), log.size(), id.to_string().as_bytes())
            .unwrap();
    }
    log
}

fn signed(log: &LogSnapshot) -> Vec<u8> {
    checkpoint::sign(&log.checkpoint().unwrap(), &SEED).unwrap()
}

fn prefix(ids: &[PackageId]) -> CheckedPrefix {
    let log = snapshot(ids);
    CheckedPrefix::restore(
        log.log(),
        &public_key(&SEED),
        log.checkpoint().unwrap().id(),
        &signed(&log),
        ids,
    )
    .unwrap()
}

#[test]
fn replays_every_page_from_original_anchor_after_interruption() {
    let ids: Vec<_> = (0..CAPACITY).map(package).collect();
    let base = prefix(&ids[..1]);
    let target = snapshot(&ids);
    let pin = target.checkpoint().unwrap().id();
    let envelope = signed(&target);
    let path = target.consistency(1).unwrap();
    let proofs: Vec<_> = (0..CAPACITY)
        .map(|i| target.inclusion(i).unwrap())
        .collect();
    let entries: Vec<_> = ids
        .iter()
        .enumerate()
        .skip(1)
        .map(|(i, &package)| Entry {
            index: i as u64,
            package,
            path: &proofs[i],
        })
        .collect();
    let begin = || base.stage(&envelope, &path).unwrap();
    assert_eq!(begin().scope(), ConsistencyScope::Extension);
    assert!(begin().page(pin, &entries[..PAGE_LIMIT + 1]).is_err());
    assert!(begin().page(pin, &[]).is_err());
    assert!(begin().page(pin, &entries[1..2]).is_err());
    assert!(begin().page(base.checkpoint().id(), &entries[..1]).is_err());
    let partial = begin().page(pin, &entries[..PAGE_LIMIT]).unwrap();
    assert_eq!(partial.next_index(), 17);
    assert_eq!(partial.finish().unwrap_err().code(), "feed_incomplete");
    assert_eq!(base.snapshot().size(), 1);
    let mut stage = begin();
    for page in entries.chunks(PAGE_LIMIT) {
        stage = stage.page(pin, page).unwrap();
    }
    let result = stage.finish().unwrap();
    assert_eq!(
        result.snapshot().encode().unwrap(),
        target.encode().unwrap()
    );
    assert_eq!(result.envelope(), envelope);
    assert_eq!(
        result.stage(base.envelope(), &[]).unwrap_err().code(),
        "feed_rollback"
    );
    let equal = result.stage(&envelope, &[]).unwrap();
    assert_eq!(equal.scope(), ConsistencyScope::EqualTree);
    assert_eq!(equal.finish().unwrap().envelope(), envelope);
    let mut excess = ids;
    excess.push(package(CAPACITY));
    assert_eq!(
        result
            .stage(&signed(&snapshot(&excess)), &[])
            .unwrap_err()
            .code(),
        "feed_capacity"
    );
}

#[test]
fn rejects_signed_duplicate_even_with_a_valid_inclusion_path() {
    let base = prefix(&[]);
    let id = package(0);
    let target = snapshot(&[id, id]);
    let pin = target.checkpoint().unwrap().id();
    let envelope = signed(&target);
    let stage = base.stage(&envelope, &[]).unwrap();
    assert_eq!(stage.scope(), ConsistencyScope::EmptyPrefix);
    let entry = |index, path| Entry {
        index,
        package: id,
        path,
    };
    let first = target.inclusion(0).unwrap();
    let next = target.inclusion(1).unwrap();
    assert_eq!(
        stage
            .page(pin, &[entry(0, &first), entry(1, &next)])
            .unwrap_err()
            .code(),
        "duplicate_feed_package"
    );
    assert!(
        CheckedPrefix::restore(target.log(), &public_key(&SEED), pin, &envelope, &[id, id])
            .is_err()
    );
    assert_eq!(base.snapshot().size(), 0);
}

#[test]
fn rejects_bad_paths_and_distinguishes_authenticated_conflict() {
    let base = prefix(&[package(0)]);
    let fork = prefix(&[package(1)]);
    let conflict = base.stage(fork.envelope(), &[]).unwrap_err();
    assert_eq!(conflict.code(), "incompatible_authenticated_checkpoints");
    let target = snapshot(&[package(0), package(1)]);
    let envelope = signed(&target);
    let pin = target.checkpoint().unwrap().id();
    let proof = target.consistency(1).unwrap();
    assert!(base.stage(&envelope, &[]).is_err());
    assert!(
        base.stage(&envelope, &target.inclusion(1).unwrap())
            .is_err()
    );
    let stage = base.stage(&envelope, &proof).unwrap();
    assert!(
        stage
            .page(
                pin,
                &[Entry {
                    index: 1,
                    package: package(1),
                    path: &proof
                }]
            )
            .is_err()
    );
    let wrong = checkpoint::sign(&target.checkpoint().unwrap(), &[7; 32]).unwrap();
    assert!(base.stage(&wrong, &proof).is_err());
    let restore = |pin, ids: &[PackageId]| {
        CheckedPrefix::restore(target.log(), &public_key(&SEED), pin, &envelope, ids)
    };
    assert!(restore(base.checkpoint().id(), &[package(0), package(1)]).is_err());
    assert!(restore(pin, &[package(1), package(0)]).is_err());
    assert_eq!(base.checkpoint().size(), 1);
}
