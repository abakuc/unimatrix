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

#[test]
fn observation_credit_is_scoped_to_policy_time_and_conflicts() {
    use unimatrix_attestation::{
        feed::observation::{Assignment, Credit, Evidence, Grant, Interval, Withdrawal},
        policy::PublicKey,
        witness,
    };
    use unimatrix_core::PolicyId;
    let a = snapshot(&[package(1)]);
    let b = snapshot(&[package(1), package(2)]);
    let fork = signed(&snapshot(&[package(1), package(3)]));
    let previous = signed(&a);
    let next = signed(&b);
    let signer = public_key(&SEED);
    let path = b.consistency(1).unwrap();
    let pin = a.checkpoint().unwrap().id();
    let ready = witness::WitnessReady::prepare(
        &checkpoint::verify(&previous, a.log(), &signer).unwrap(),
        &checkpoint::verify(&next, b.log(), &signer).unwrap(),
        pin,
        &path,
    )
    .unwrap();
    let witness_seed = [41; 32];
    let original = witness::sign(&ready, &witness_seed).unwrap();
    let mut input = Evidence {
        previous: &previous,
        next: &next,
        path: &path,
        observation: Some(&original),
        compared: &[],
    };
    let grant = Grant {
        key: PublicKey::from_bytes(signer).unwrap(),
        operator: [1; 32],
        from: 10,
        until: 30,
        withdrawal: Withdrawal::Clear,
    };
    let mut assignment = Assignment {
        policy: PolicyId::of(b"historical").unwrap(),
        log: a.log().clone(),
        signer: grant,
        observer: Grant {
            key: PublicKey::from_bytes(public_key(&witness_seed)).unwrap(),
            operator: [2; 32],
            withdrawal: Withdrawal::Effective(20),
            ..grant
        },
    };
    let tip = Some(assignment.policy);
    let at = |earliest, latest| Some(Interval { earliest, latest });
    for (lo, hi) in [(10, 10), (15, 19)] {
        assert_eq!(
            assignment.assess(pin, tip, at(lo, hi), &input).unwrap(),
            Credit::Eligible {
                operator: [2; 32],
                previous: pin,
                next: b.checkpoint().unwrap().id()
            }
        );
    }
    let time = at(15, 15);
    for interval in [None, at(19, 20), at(9, 10), at(15, 14)] {
        assert_eq!(
            assignment.assess(pin, tip, interval, &input).unwrap(),
            Credit::Unknown
        );
    }
    for interval in [at(20, 20), at(30, 30), at(9, 9)] {
        assert_eq!(
            assignment.assess(pin, tip, interval, &input).unwrap(),
            Credit::Ineligible
        );
    }
    assert_eq!(
        assignment.assess(pin, None, time, &input).unwrap(),
        Credit::Unknown
    );
    assert_eq!(
        assignment
            .assess(pin, Some(PolicyId::of(b"later").unwrap()), time, &input)
            .unwrap(),
        Credit::Unknown
    );
    assignment.observer.withdrawal = Withdrawal::Unknown;
    assert_eq!(
        assignment.assess(pin, tip, time, &input).unwrap(),
        Credit::Unknown
    );
    assignment.observer.withdrawal = Withdrawal::Clear;
    assignment.observer.operator = grant.operator;
    assert_eq!(
        assignment.assess(pin, tip, time, &input).unwrap(),
        Credit::Ineligible
    );
    assignment.observer.operator = [2; 32];
    assert!(
        assignment
            .assess(b.checkpoint().unwrap().id(), tip, time, &input)
            .is_err()
    );
    input.observation = Some(&previous);
    assert!(assignment.assess(pin, tip, time, &input).is_err());
    input.observation = None;
    assert_eq!(
        assignment.assess(pin, tip, time, &input).unwrap(),
        Credit::Missing
    );
    input.compared = &[b"garbage"];
    assert!(assignment.assess(pin, tip, time, &input).is_err());
    let other = [fork.as_slice()];
    input.compared = &other;
    assert!(matches!(
        assignment.assess(pin, tip, time, &input).unwrap(),
        Credit::Disputed { .. }
    ));
}

// F44, seed 144. Two synthetic roles on one test host. A checkpoint
// conflict alone cannot authenticate either witness statement.
#[test]
fn f44_signed_witness_views_preserve_disagreement_in_both_orders() {
    use unimatrix_attestation::{
        feed::observation::{Assignment, Credit, Evidence, Grant, Interval, Withdrawal},
        policy::PublicKey,
        witness,
    };
    use unimatrix_core::PolicyId;

    let base = snapshot(&[package(144)]);
    let previous = signed(&base);
    let pin = base.checkpoint().unwrap().id();
    let signer = public_key(&SEED);
    let grant = Grant {
        key: PublicKey::from_bytes(signer).unwrap(),
        operator: [1; 32],
        from: 10,
        until: 30,
        withdrawal: Withdrawal::Clear,
    };
    let branch = |n: u8| {
        let log = snapshot(&[package(144), package(u64::from(n))]);
        let next = signed(&log);
        let path = log.consistency(1).unwrap();
        let ready = witness::WitnessReady::prepare(
            &checkpoint::verify(&previous, base.log(), &signer).unwrap(),
            &checkpoint::verify(&next, base.log(), &signer).unwrap(),
            pin,
            &path,
        )
        .unwrap();
        let seed = [n; 32];
        let assignment = Assignment {
            policy: PolicyId::of(b"F44").unwrap(),
            log: base.log().clone(),
            signer: grant,
            observer: Grant {
                key: PublicKey::from_bytes(public_key(&seed)).unwrap(),
                operator: [n; 32],
                ..grant
            },
        };
        (
            assignment,
            next,
            path,
            witness::sign(&ready, &seed).unwrap(),
            log.checkpoint().unwrap().id(),
        )
    };
    let left = branch(2);
    let right = branch(3);
    assert_ne!(left.4, right.4);
    for (view, other) in [(&left, &right), (&right, &left)] {
        let (assignment, next, path, observation, id) = view;
        let assess = |receipt: &[u8], compared: &[&[u8]]| {
            assignment.assess(
                pin,
                Some(assignment.policy),
                Some(Interval {
                    earliest: 15,
                    latest: 15,
                }),
                &Evidence {
                    previous: &previous,
                    next,
                    path,
                    observation: Some(receipt),
                    compared,
                },
            )
        };
        let eligible = Credit::Eligible {
            operator: assignment.observer.operator,
            previous: pin,
            next: *id,
        };
        assert_eq!(assess(observation, &[]).unwrap(), eligible);
        assert!(assess(&other.3, &[]).is_err());
        assert!(assess(observation, &[&other.3]).is_err());
        assert_eq!(
            assess(observation, &[next, next, &other.1]).unwrap(),
            Credit::Disputed {
                first: *id,
                second: other.4
            }
        );
        assert_eq!(assess(observation, &[next]).unwrap(), eligible);
    }
}
